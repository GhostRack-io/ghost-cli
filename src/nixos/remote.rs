//! Remote builds (item 323g4): `ghost nixos build` and `ghost nixos deploy`
//! lock a local flake here and upload its source to the Nix app in chunks,
//! or name a hosted flake the builder fetches itself, then follow the build
//! on a leased builder; the generation lands in the instance's location
//! cache. Ctrl-C leaves the build running.
use std::{io::Write as _, time::Duration};

use anyhow::{Context as _, Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use ghostrack_client_api::flake_ref;

use super::{BuildArgs, app_mutation, archive, build, derived_key, one_configuration};
use crate::{
    ApiClient, JobUnsuccessful,
    api::{is_transient, rejection},
};

/// The most source a remote build takes (its compressed `tar.zst`).
const MAXIMUM_SOURCE: u64 = 64 * 1024 * 1024;
/// How often a followed build is read.
const POLL: Duration = Duration::from_secs(2);
/// Tries of one source chunk after a transient failure.
const CHUNK_ATTEMPTS: u32 = 3;

#[derive(Args, Clone, Default)]
pub(crate) struct RemoteArgs {
    /// Builder tier (2k, 4k, 8k, 16k or 32k); later builds of this
    /// configuration start from it. Without it, the tier the last builds settled on.
    #[arg(long, value_parser = ["2k", "4k", "8k", "16k", "32k"])]
    tier: Option<String>,
    /// The build's time limit in minutes (default 120, at most 720).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=720))]
    max_time: Option<u32>,
}

#[derive(Deserialize)]
struct Created {
    build_id: Uuid,
    /// `receiving` for a new build; a create repeated under its key answers
    /// where the build is now.
    #[serde(default)]
    state: Option<String>,
    chunk_bytes: usize,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    max_seconds: Option<u32>,
    /// What the create holds: the tier's ceiling over the time limit.
    #[serde(default)]
    hold_microusd: Option<u64>,
}

impl Created {
    /// The tier and the hold, before the build is queued:
    /// `Holds $0.0500 for a ≥ 2,000 builder, 2 h at most`.
    fn hold_line(&self) -> Option<String> {
        let tier = tier_name(self.tier.as_deref()?);
        let cap = cap_text(self.max_seconds?);
        Some(match self.hold_microusd {
            Some(hold) => format!(
                "Holds {} for a {tier} builder, {cap} at most",
                dollars(hold)
            ),
            None => format!("A {tier} builder, {cap} at most"),
        })
    }

    /// Whether the build still takes its source. One that went on has it,
    /// and one that ended has deleted it: its chunks are refused.
    fn takes_source(&self) -> bool {
        self.state
            .as_deref()
            .is_none_or(|state| state == "receiving")
    }
}

/// A build as the Nix app answers it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Status {
    pub build_id: Uuid,
    pub generation_id: Uuid,
    pub state: String,
    pub ending: Option<String>,
    pub tier: String,
    pub next_tier: String,
    pub root_path: Option<String>,
    pub seconds: Option<u64>,
    pub amount_microusd: Option<u64>,
    pub failure: Option<String>,
    pub log_tail: String,
    pub log_bytes: u64,
    /// A hosted flake's reference as given, and the locked URL and commit
    /// the builder fetched.
    pub flake_ref: Option<String>,
    pub source_ref: Option<String>,
    pub source_commit: Option<String>,
}

impl Status {
    fn ended(&self) -> bool {
        matches!(self.state.as_str(), "done" | "failed" | "cancelled")
    }

    /// The tier as people read it: `≥ 4,000`.
    fn tier_name(&self) -> String {
        tier_name(&self.tier)
    }

    /// What the build prints at its end.
    pub fn receipt(&self) -> Value {
        json!({
            "build_id": self.build_id,
            "generation_id": self.generation_id,
            "root_path": self.root_path,
            "tier": self.tier,
            "next_tier": self.next_tier,
            "seconds": self.seconds,
            "amount": self.amount_microusd.map(dollars),
            "source_ref": self.source_ref,
        })
    }
}

fn tier_name(key: &str) -> String {
    match key {
        "2k" => "≥ 2,000",
        "4k" => "≥ 4,000",
        "8k" => "≥ 8,000",
        "16k" => "≥ 16,000",
        "32k" => "≥ 32,000",
        other => other,
    }
    .to_owned()
}

/// A time limit as people read it: `2 h`, `90 min`.
fn cap_text(seconds: u32) -> String {
    if seconds.is_multiple_of(3600) {
        format!("{}\u{a0}h", seconds / 3600)
    } else if seconds.is_multiple_of(60) {
        format!("{}\u{a0}min", seconds / 60)
    } else {
        format!("{seconds}\u{a0}s")
    }
}

/// Microdollars as dollars: `$0.0012`.
fn dollars(microusd: u64) -> String {
    format!(
        "${}.{:04}",
        microusd / 1_000_000,
        microusd % 1_000_000 / 100
    )
}

/// What a followed build's state change says, terse.
fn state_line(status: &Status) -> Option<String> {
    match status.state.as_str() {
        "queued" | "leasing" => Some(format!("Queued for a {} builder", status.tier_name())),
        "building" => Some("Building".into()),
        "publishing" => Some("Uploading".into()),
        "done" => Some(format!(
            "Done in {} s · {}",
            status.seconds.unwrap_or(0),
            dollars(status.amount_microusd.unwrap_or(0))
        )),
        "failed" | "cancelled" => status.failure.clone(),
        _ => None,
    }
}

/// The part of `tail` (the last bytes of a build's output, which wrote
/// `total` bytes) after the first `printed`, and whether output between was
/// lost to the tail's bound.
pub(super) fn new_output(tail: &str, total: u64, printed: u64) -> (&str, bool) {
    let new = total.saturating_sub(printed);
    let new = usize::try_from(new).unwrap_or(usize::MAX);
    if new == 0 {
        return ("", false);
    }
    if new > tail.len() {
        return (tail, true);
    }
    let mut start = tail.len() - new;
    while !tail.is_char_boundary(start) {
        start += 1;
    }
    (&tail[start..], false)
}

/// How a remote build went: ended (done, or failed with its status as the
/// error), or still running when the wait was over.
pub(super) enum Outcome {
    Done(Box<Status>),
    Running(Value),
}

/// A hosted flake's reference without its `#NAME`, and the configuration
/// that names or `--configuration` does.
pub(super) fn hosted(text: &str, option: Option<&str>) -> Result<(String, String)> {
    let (reference, fragment) = flake_ref::split_configuration(text);
    let name = one_configuration(fragment, option)?
        .with_context(|| format!("name the configuration: --flake-ref {reference}#NAME"))?;
    ensure!(build::valid_name(&name), "invalid NixOS configuration name");
    flake_ref::check(reference).map_err(|error| anyhow::anyhow!(error))?;
    Ok((reference.to_owned(), name))
}

/// The create's body for `args` and the source it uploads (none for a
/// hosted flake), with the local flake's revision.
async fn create_body(
    instance: Uuid,
    args: &BuildArgs,
) -> Result<(Value, Option<Vec<u8>>, Option<String>)> {
    if let Some(text) = &args.flake_ref {
        let (reference, configuration) = hosted(text, args.flake.configuration.as_deref())?;
        let body = json!({
            "instance_id": instance,
            "configuration": configuration,
            "flake_ref": reference,
        });
        return Ok((body, None, None));
    }
    let (locked, configuration) = build::resolve(&args.flake.local(instance)?).await?;
    let scratch = tempfile::Builder::new().prefix("ghost-nixos-").tempdir()?;
    let file = scratch.path().join("source.tar.zst");
    archive::export_source(&file, &locked.source).await?;
    let bytes = tokio::fs::read(&file).await?;
    ensure!(
        bytes.len() as u64 <= MAXIMUM_SOURCE,
        "the flake source archive exceeds 64 MiB, the most a remote build takes"
    );
    let body = json!({
        "instance_id": instance,
        "configuration": configuration,
        "source_sha256": format!("{:x}", Sha256::digest(&bytes)),
        "source_bytes": bytes.len(),
    });
    Ok((body, Some(bytes), locked.revision))
}

/// Build `args`' configuration remotely under `key`, then follow it for
/// `wait` (`None`: to its end; zero: the receipt once it is queued). With
/// the flake's revision: the local one's, or the commit the builder fetched.
pub(super) async fn build(
    api: &ApiClient,
    instance: Uuid,
    args: &BuildArgs,
    remote: &RemoteArgs,
    key: &str,
    wait: Option<Duration>,
) -> Result<(Outcome, Option<String>)> {
    let (mut body, bytes, revision) = create_body(instance, args).await?;
    if let Some(tier) = &remote.tier {
        body["tier"] = json!(tier);
    }
    if let Some(minutes) = remote.max_time {
        body["max_seconds"] = json!(minutes * 60);
    }
    let created: Created = serde_json::from_value(
        app_mutation(api, "/builds", &body, &derived_key("build", key)).await?,
    )
    .context("invalid build receipt")?;
    let id = created.build_id;
    if let Some(line) = created.hold_line() {
        eprintln!("{line}");
    }
    let queued = submit(api, &created, bytes.as_deref().unwrap_or_default(), key).await?;
    if wait == Some(Duration::ZERO) {
        return Ok((Outcome::Running(queued), revision));
    }
    let outcome = follow(api, id, wait).await?;
    let revision = match &outcome {
        Outcome::Done(status) if args.flake_ref.is_some() => status.source_commit.clone(),
        _ => revision,
    };
    Ok((outcome, revision))
}

/// A public build's reference and output (item 349a), from `REF#OUTPUT`:
/// the reference pinned to a commit, the output one a public build takes.
pub(super) fn public_target(text: &str) -> Result<(String, String)> {
    let (reference, output) = flake_ref::split_configuration(text);
    let output = output.with_context(|| {
        format!("name the output: --public {reference}#packages.x86_64-linux.NAME")
    })?;
    let checked = flake_ref::check(reference).map_err(|error| anyhow::anyhow!(error))?;
    ensure!(
        checked.commit.is_some(),
        "a public build names a commit: github:OWNER/REPO/COMMIT or ?rev=COMMIT"
    );
    ensure!(
        flake_ref::public_output(output),
        "the output is packages.x86_64-linux.NAME, devShells.x86_64-linux.NAME, checks.x86_64-linux.NAME or nixosConfigurations.NAME.config.system.build.toplevel"
    );
    Ok((reference.to_owned(), output.to_owned()))
}

/// `ghost nixos build --public REF#OUTPUT`: build one output of a flake at a
/// commit into the public cache under `key`, then follow it for `wait` as
/// an instance's build.
pub(super) async fn public_build(
    api: &ApiClient,
    text: &str,
    remote: &RemoteArgs,
    key: &str,
    wait: Option<Duration>,
) -> Result<Outcome> {
    let (reference, output) = public_target(text)?;
    let mut body = json!({ "flake_ref": reference, "output": output });
    if let Some(tier) = &remote.tier {
        body["tier"] = json!(tier);
    }
    if let Some(minutes) = remote.max_time {
        body["max_seconds"] = json!(minutes * 60);
    }
    let created: Created = serde_json::from_value(
        app_mutation(
            api,
            "/public/builds",
            &body,
            &derived_key("public-build", key),
        )
        .await?,
    )
    .context("invalid build receipt")?;
    if let Some(line) = created.hold_line() {
        eprintln!("{line}");
    }
    if wait == Some(Duration::ZERO) {
        return Ok(Outcome::Running(json!({
            "build_id": created.build_id,
            "settled": false,
            "status_target": format!("/builds/{}", created.build_id),
        })));
    }
    follow(api, created.build_id, wait).await
}

/// Send `bytes` as the created build's source, then queue it: what `done`
/// answers. A build past `receiving` (its create repeated) is sent none;
/// its `done` answers where it is.
async fn submit(api: &ApiClient, created: &Created, bytes: &[u8], key: &str) -> Result<Value> {
    let id = created.build_id;
    if created.takes_source() {
        ensure!(created.chunk_bytes > 0, "invalid build chunk size");
        for (index, chunk) in bytes.chunks(created.chunk_bytes).enumerate() {
            put_chunk(api, id, index, chunk, key).await?;
        }
    }
    app_mutation(
        api,
        &format!("/builds/{id}/source/done"),
        &json!({}),
        &derived_key("build-done", key),
    )
    .await
}

async fn put_chunk(api: &ApiClient, id: Uuid, index: usize, chunk: &[u8], key: &str) -> Result<()> {
    let target = format!("/builds/{id}/source/{index}");
    let key = derived_key(&format!("build-chunk-{index}"), key);
    for attempt in 1..=CHUNK_ATTEMPTS {
        match api
            .app_bytes("nix", "PUT", &target, chunk.to_vec(), &key)
            .await
        {
            Ok(_) => return Ok(()),
            Err(error) if is_transient(&error) && attempt < CHUNK_ATTEMPTS => {
                tokio::time::sleep(Duration::from_secs(1 << (attempt - 1))).await;
            }
            Err(error) => {
                return Err(error.context(format!("upload source chunk {index} of build {id}")));
            }
        }
    }
    unreachable!("the last attempt returns")
}

/// Read build `id` until it ends or `wait` is over, printing its new output
/// and its state changes to standard error.
async fn follow(api: &ApiClient, id: Uuid, wait: Option<Duration>) -> Result<Outcome> {
    let deadline = wait.map(|wait| tokio::time::Instant::now() + wait);
    let mut printed = None;
    let mut shown: Option<String> = None;
    let mut last = Value::Null;
    loop {
        match api
            .app("nix", "GET", &format!("/builds/{id}"), None, None)
            .await
        {
            Ok(value) => {
                let status: Status =
                    serde_json::from_value(value.clone()).context("invalid build status")?;
                // Its output so far is shown once, then what follows.
                let (output, gap) =
                    new_output(&status.log_tail, status.log_bytes, printed.unwrap_or(0));
                let mut stderr = std::io::stderr().lock();
                if gap && printed.is_some() {
                    let _ = writeln!(stderr, "…");
                }
                let _ = stderr.write_all(output.as_bytes());
                printed = Some(status.log_bytes);
                let line = state_line(&status);
                if line.is_some() && line != shown {
                    if let Some(line) = &line {
                        let _ = writeln!(stderr, "{line}");
                    }
                    shown = line;
                }
                drop(stderr);
                last = value;
                if status.ended() {
                    return if status.state == "done" {
                        Ok(Outcome::Done(Box::new(status)))
                    } else {
                        let message = format!(
                            "build {id} ended {}{}",
                            status.state,
                            status
                                .failure
                                .as_deref()
                                .map(|failure| format!(": {failure}"))
                                .unwrap_or_default()
                        );
                        Err(JobUnsuccessful {
                            snapshot: last,
                            message,
                        }
                        .into())
                    };
                }
            }
            Err(error)
                if is_transient(&error)
                    || rejection(&error).is_some_and(|answer| answer.status == 404) => {}
            Err(error) => return Err(error),
        }
        let sleep = tokio::time::sleep(POLL);
        tokio::select! {
            () = sleep => {}
            _ = tokio::signal::ctrl_c() => {
                anyhow::bail!("build {id} goes on; `ghost nixos cancel {id}` ends it");
            }
        }
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Ok(Outcome::Running(json!({
                "build_id": id,
                "settled": false,
                "last_observed": last,
                "status_target": format!("/builds/{id}"),
            })));
        }
    }
}

/// `ghost nixos cancel`: end a build; the seconds it used are charged.
pub(super) async fn cancel(api: &ApiClient, build: Uuid) -> Result<Value> {
    app_mutation(
        api,
        &format!("/builds/{build}/cancel"),
        &json!({}),
        &crate::fresh_idempotency_key(),
    )
    .await
}

/// `ghost nixos providers`: the account's trusted providers, or a new list.
pub(super) async fn providers(api: &ApiClient, set: Option<&[Uuid]>, clear: bool) -> Result<Value> {
    let list = if clear { Some(&[][..]) } else { set };
    let Some(list) = list else {
        return api.app("nix", "GET", "/builds/settings", None, None).await;
    };
    let body = json!({ "trusted_providers": list });
    let key = crate::fresh_idempotency_key();
    for delay in [1, 2] {
        match api
            .app("nix", "PUT", "/builds/settings", Some(&body), Some(&key))
            .await
        {
            Err(error) if is_transient(&error) => {
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            result => return result,
        }
    }
    api.app("nix", "PUT", "/builds/settings", Some(&body), Some(&key))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_output_is_what_follows_the_printed_bytes() {
        let tail = "line one\nline two\n";
        // Nothing printed yet: all of it.
        assert_eq!(new_output(tail, 18, 0), (tail, false));
        // Nine more bytes after the first nine.
        assert_eq!(new_output(tail, 18, 9), ("line two\n", false));
        assert_eq!(new_output(tail, 18, 18), ("", false));
        // More new bytes than the tail keeps: the tail, with a gap.
        assert_eq!(new_output(tail, 100, 10), (tail, true));
        // A cut inside a character moves to its end.
        assert_eq!(new_output("aé", 3, 1), ("é", false));
        assert_eq!(new_output("aé", 3, 2), ("", false));
    }

    #[tokio::test]
    async fn a_repeated_create_of_a_build_past_receiving_sends_no_source() {
        let id = Uuid::now_v7();
        let done = json!({"build_id": id, "state": "done", "tier": "2k", "next_tier": "2k",
                          "seconds": 84, "amount_microusd": 1_200, "log_tail": "", "log_bytes": 0});
        let (url, requests) =
            crate::tests::canned_server(vec![(200, done.to_string()), (200, done.to_string())])
                .await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let created: Created = serde_json::from_value(
            json!({"build_id": id, "state": "done", "chunk_bytes": 1_048_576}),
        )
        .unwrap();
        assert!(!created.takes_source());
        submit(&api, &created, &[7; 10], "remote-fixture-key-01")
            .await
            .unwrap();
        // No chunk: the build ended and deleted its source.
        assert_eq!(
            crate::tests::request_lines(&requests),
            [format!("POST /api/mut/v1/apps/nix/builds/{id}/source/done")]
        );
        let Outcome::Done(status) = follow(&api, id, None).await.unwrap() else {
            panic!("the build ended");
        };
        assert_eq!(status.seconds, Some(84));
        assert_eq!(
            crate::tests::request_lines(&requests)[1],
            format!("GET /v1/apps/nix/builds/{id}")
        );
        // A new build, and an answer without its state, take the source.
        for answer in [
            json!({"build_id": id, "state": "receiving", "chunk_bytes": 1}),
            json!({"build_id": id, "chunk_bytes": 1}),
        ] {
            assert!(
                serde_json::from_value::<Created>(answer)
                    .unwrap()
                    .takes_source()
            );
        }
    }

    fn hosted_args(flake_ref: &str, configuration: Option<&str>) -> BuildArgs {
        BuildArgs {
            flake: super::super::FlakeArgs {
                flake: ".".into(),
                configuration: configuration.map(str::to_owned),
            },
            flake_ref: Some(flake_ref.into()),
        }
    }

    #[test]
    fn a_hosted_flake_names_one_configuration() {
        assert_eq!(
            hosted("github:org/repo#web", None).unwrap(),
            ("github:org/repo".into(), "web".into())
        );
        assert_eq!(
            hosted("github:org/repo", Some("web")).unwrap(),
            ("github:org/repo".into(), "web".into())
        );
        assert_eq!(hosted("github:org/repo#web", Some("web")).unwrap().1, "web");
        let two = hosted("github:org/repo#a", Some("b")).unwrap_err();
        assert_eq!(
            two.to_string(),
            "#a and --configuration b name two configurations"
        );
        let none = hosted("github:org/repo", None).unwrap_err();
        assert_eq!(
            none.to_string(),
            "name the configuration: --flake-ref github:org/repo#NAME"
        );
        let local = hosted("path:/srv/flake#web", None).unwrap_err();
        assert!(local.to_string().contains("only github:"), "{local}");
    }

    #[tokio::test]
    async fn a_hosted_build_is_created_with_its_reference_and_no_source() {
        #[derive(clap::Parser)]
        struct RemoteCli {
            #[command(flatten)]
            remote: RemoteArgs,
        }
        let options =
            <RemoteCli as clap::Parser>::try_parse_from(["build", "--tier", "32k"]).unwrap();
        let instance = Uuid::now_v7();
        let id = Uuid::now_v7();
        let created = json!({"build_id": id, "state": "queued", "chunk_bytes": 1_048_576,
                             "tier": "32k", "max_seconds": 7200, "hold_microusd": 1_000_000});
        let queued = json!({"build_id": id, "state": "queued", "tier": "32k", "next_tier": "32k",
                            "log_tail": "", "log_bytes": 0});
        let (url, requests) = crate::tests::canned_server(vec![
            (201, created.to_string()),
            (200, queued.to_string()),
        ])
        .await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let args = hosted_args(
            "github:org/repo/0123456789abcdef0123456789abcdef01234567#web",
            None,
        );
        let (outcome, revision) = build(
            &api,
            instance,
            &args,
            &options.remote,
            "remote-fixture-key-01",
            Some(Duration::ZERO),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Outcome::Running(_)));
        assert_eq!(revision, None);
        assert_eq!(
            crate::tests::request_lines(&requests),
            [
                "POST /api/mut/v1/apps/nix/builds".to_owned(),
                format!("POST /api/mut/v1/apps/nix/builds/{id}/source/done"),
            ]
        );
        let body: Value = serde_json::from_slice(&requests.lock().unwrap()[0].1).unwrap();
        assert_eq!(
            body,
            json!({
                "instance_id": instance,
                "configuration": "web",
                "tier": "32k",
                "flake_ref": "github:org/repo/0123456789abcdef0123456789abcdef01234567",
            })
        );
        let created: Created = serde_json::from_value(created).unwrap();
        assert_eq!(
            created.hold_line().as_deref(),
            Some("Holds $1.0000 for a ≥ 32,000 builder, 2\u{a0}h at most")
        );
    }

    #[test]
    fn a_public_build_names_a_commit_and_an_output() {
        const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            public_target(&format!(
                "github:org/repo/{COMMIT}#packages.x86_64-linux.hello"
            ))
            .unwrap(),
            (
                format!("github:org/repo/{COMMIT}"),
                "packages.x86_64-linux.hello".to_owned()
            )
        );
        assert!(
            public_target(&format!(
                "git+https://codeberg.org/a/b?rev={COMMIT}#nixosConfigurations.web.config.system.build.toplevel"
            ))
            .is_ok()
        );
        let unpinned = public_target("github:org/repo/main#packages.x86_64-linux.hello")
            .unwrap_err()
            .to_string();
        assert!(unpinned.contains("names a commit"), "{unpinned}");
        let output = public_target(&format!("github:org/repo/{COMMIT}#hello"))
            .unwrap_err()
            .to_string();
        assert!(output.contains("packages.x86_64-linux.NAME"), "{output}");
        let none = public_target(&format!("github:org/repo/{COMMIT}"))
            .unwrap_err()
            .to_string();
        assert!(none.contains("name the output"), "{none}");
    }

    #[tokio::test]
    async fn a_public_build_posts_its_reference_and_output() {
        #[derive(clap::Parser)]
        struct RemoteCli {
            #[command(flatten)]
            remote: RemoteArgs,
        }
        let options =
            <RemoteCli as clap::Parser>::try_parse_from(["build", "--max-time", "30"]).unwrap();
        let id = Uuid::now_v7();
        let created = json!({"build_id": id, "state": "queued", "chunk_bytes": 1_048_576,
                             "tier": "8k", "max_seconds": 1800, "hold_microusd": 1_000});
        let (url, requests) = crate::tests::canned_server(vec![(201, created.to_string())]).await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let text = "github:org/repo/0123456789abcdef0123456789abcdef01234567#devShells.x86_64-linux.default";
        let outcome = public_build(
            &api,
            text,
            &options.remote,
            "remote-fixture-key-02",
            Some(Duration::ZERO),
        )
        .await
        .unwrap();
        let Outcome::Running(receipt) = outcome else {
            panic!("the build was not followed");
        };
        assert_eq!(receipt["build_id"], json!(id));
        assert_eq!(
            crate::tests::request_lines(&requests),
            ["POST /api/mut/v1/apps/nix/public/builds".to_owned()]
        );
        let body: Value = serde_json::from_slice(&requests.lock().unwrap()[0].1).unwrap();
        assert_eq!(
            body,
            json!({
                "flake_ref": "github:org/repo/0123456789abcdef0123456789abcdef01234567",
                "output": "devShells.x86_64-linux.default",
                "max_seconds": 1800,
            })
        );
    }

    #[test]
    fn states_read_as_terse_facts() {
        let status = |state: &str| Status {
            state: state.into(),
            tier: "4k".into(),
            seconds: Some(84),
            amount_microusd: Some(1_200),
            failure: Some("The build failed (exit 1).".into()),
            ..Status::default()
        };
        assert_eq!(
            state_line(&status("queued")).as_deref(),
            Some("Queued for a ≥ 4,000 builder")
        );
        assert_eq!(state_line(&status("building")).as_deref(), Some("Building"));
        assert_eq!(
            state_line(&status("publishing")).as_deref(),
            Some("Uploading")
        );
        assert_eq!(
            state_line(&status("done")).as_deref(),
            Some("Done in 84 s · $0.0012")
        );
        assert_eq!(
            state_line(&status("failed")).as_deref(),
            Some("The build failed (exit 1).")
        );
        assert_eq!(state_line(&status("receiving")), None);
        assert_eq!(dollars(250_000), "$0.2500");
    }
}
