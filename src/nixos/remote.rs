//! Remote builds (item 323g4): `ghost nixos build` and `ghost nixos deploy`
//! lock a local flake here and upload its source straight to a Nix node,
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
    api::{is_transient, rejection, rejection_code},
    builder::Tier,
    placement::{LeaseFilterArgs, parse_build_time_limit},
};

/// The most source a remote build takes (its compressed `tar.zst`).
const MAXIMUM_SOURCE: u64 = 64 * 1024 * 1024;
/// How often a followed build is read, and a deployment and its snapshot job:
/// the least between two reads across the network.
pub(super) const POLL: Duration = Duration::from_secs(5);
/// Tries of an upload after a transient failure.
const SOURCE_ATTEMPTS: u32 = 3;

#[derive(Args, Clone, Default)]
pub(crate) struct RemoteArgs {
    /// Builder tier; later builds of this configuration start from it. Without
    /// it, the tier the last builds settled on.
    #[arg(long, value_enum)]
    tier: Option<Tier>,
    /// The build's time limit: 90m, 2h, or minutes without a unit (default 2h,
    /// at most 12h).
    #[arg(long, value_name = "TIME", value_parser = parse_build_time_limit)]
    max_time: Option<u32>,
    #[command(flatten)]
    filter: LeaseFilterArgs,
}

#[derive(Deserialize)]
struct Created {
    build_id: Uuid,
    /// `receiving` for a new build; a create repeated under its key answers
    /// where the build is now.
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    source_upload: Option<SourceUpload>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    max_seconds: Option<u32>,
    /// What the create holds: the tier's ceiling over the time limit.
    #[serde(default)]
    hold_microusd: Option<u64>,
}

#[derive(Deserialize)]
struct SourceUpload {
    url: String,
    token: String,
}

#[derive(Deserialize)]
struct StoredSource {
    id: Uuid,
    sha256: [u8; 32],
    bytes: u64,
    #[serde(default)]
    complete: Option<bool>,
}

impl SourceUpload {
    fn url(&self, id: Uuid) -> Result<reqwest::Url> {
        let url = reqwest::Url::parse(&self.url).context("invalid Nix source upload URL")?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == format!("/v1/sources/{id}"),
            "invalid Nix source upload URL"
        );
        Ok(url)
    }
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
    /// and one that ended accepts no source.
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
    /// Nil for a public build.
    pub instance_id: Option<Uuid>,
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
        let mut receipt = json!({
            "build_id": self.build_id,
            "generation_id": self.generation_id,
            "root_path": self.root_path,
            "tier": self.tier,
            "next_tier": self.next_tier,
            "seconds": self.seconds,
            "amount": self.amount_microusd.map(dollars),
            "source_ref": self.source_ref,
        });
        // A public build's generation is its release, which `ghost nixos
        // public pin`, `unpin` and `delete` take.
        if self.instance_id.is_some_and(|instance| instance.is_nil()) {
            receipt["release_id"] = json!(self.generation_id);
        }
        receipt
    }
}

/// `≥ 12,000` for `12k`, whichever tiers the backend has; any other key as
/// it is.
fn tier_name(key: &str) -> String {
    match key.strip_suffix('k') {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            format!("≥ {digits},000")
        }
        _ => key.to_owned(),
    }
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
        "source_upload": "node",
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
    if let Some(tier) = remote.tier {
        body["tier"] = json!(tier.key());
    }
    if let Some(seconds) = remote.max_time {
        body["max_seconds"] = json!(seconds);
    }
    remote.filter.add_to(api, true, &mut body).await?;
    let mut created = admit(api, &body, key)
        .await
        .map_err(|error| remote.filter.explain(error))?;
    let id = created.build_id;
    if let Some(line) = created.hold_line() {
        eprintln!("{line}");
    }
    let queued = match bytes {
        Some(source) if created.takes_source() => {
            submit_source(api, &mut created, &body, source, key).await?
        }
        _ => submit(api, &created, key).await?,
    };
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
    if let Some(tier) = remote.tier {
        body["tier"] = json!(tier.key());
    }
    if let Some(seconds) = remote.max_time {
        body["max_seconds"] = json!(seconds);
    }
    remote.filter.add_to(api, true, &mut body).await?;
    let created: Created = serde_json::from_value(
        app_mutation(
            api,
            "POST",
            "/public/builds",
            Some(&body),
            &derived_key("public-build", key),
        )
        .await
        .map_err(|error| remote.filter.explain(error))?,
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

async fn admit(api: &ApiClient, body: &Value, key: &str) -> Result<Created> {
    serde_json::from_value(
        app_mutation(
            api,
            "POST",
            "/builds",
            Some(body),
            &derived_key("build", key),
        )
        .await?,
    )
    .context("invalid build receipt")
}

/// Hosted builds and completed creates need only the metadata receipt.
async fn submit(api: &ApiClient, created: &Created, key: &str) -> Result<Value> {
    let id = created.build_id;
    app_mutation(
        api,
        "POST",
        &format!("/builds/{id}/source/done"),
        Some(&json!({})),
        &derived_key("build-done", key),
    )
    .await
}

async fn submit_source(
    api: &ApiClient,
    created: &mut Created,
    body: &Value,
    bytes: Vec<u8>,
    key: &str,
) -> Result<Value> {
    let id = created.build_id;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let length = bytes.len() as u64;
    let url = created
        .source_upload
        .as_ref()
        .context("the backend did not supply a Nix source upload grant")?
        .url(id)?;
    let request = crate::api::http_client_builder(crate::release())?
        .build()?
        .put(url.clone())
        .timeout(Duration::from_mins(15))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes);
    let deadline = tokio::time::Instant::now() + Duration::from_mins(15);
    let submit = async {
        for attempt in 1..=SOURCE_ATTEMPTS {
            if !created.takes_source() {
                break;
            }
            let grant = created
                .source_upload
                .as_ref()
                .context("the backend did not supply a Nix source upload grant")?;
            ensure!(
                grant.url(id)? == url,
                "the repeated create changed the Nix source node"
            );
            let answer = request
                .try_clone()
                .context("the source request could not be retried")?
                .bearer_auth(&grant.token)
                .send()
                .await;
            match answer {
                Ok(response) if response.status().is_success() => {
                    match check_source_receipt(response, id, digest, length).await {
                        Ok(()) => break,
                        // A 200 can lose its body after the node committed.
                        Err(error) if error.downcast_ref::<reqwest::Error>().is_some() => {}
                        Err(error) => return Err(error),
                    }
                }
                Ok(response) if !retry_source_status(response.status()) => {
                    anyhow::bail!(
                        "Nix source node refused build {id} with {}",
                        response.status()
                    );
                }
                Ok(_) | Err(_) => {}
            }
            if let Some(value) = source_done_once(api, created, key).await? {
                return Ok(value);
            }
            if attempt == SOURCE_ATTEMPTS {
                break;
            }
            // This replay keeps the same build and refreshes authorization.
            tokio::time::sleep(Duration::from_secs(1 << (attempt - 1))).await;
            *created = admit(api, body, key).await?;
            ensure!(
                created.build_id == id,
                "the repeated create changed the build ID"
            );
        }
        confirm_source(api, created, key).await
    };
    tokio::time::timeout_at(deadline, submit)
        .await
        .context("the build's source submission did not finish within 15 minutes")?
}

async fn check_source_receipt(
    mut response: reqwest::Response,
    build: Uuid,
    digest: [u8; 32],
    length: u64,
) -> Result<()> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= 2048,
            "invalid source node receipt"
        );
        body.extend_from_slice(&chunk);
    }
    let receipt: StoredSource =
        serde_json::from_slice(&body).context("invalid source node receipt")?;
    ensure!(
        receipt.id == build
            && receipt.sha256 == digest
            && receipt.bytes == length
            && receipt.complete != Some(false),
        "the Nix node returned a different source receipt"
    );
    Ok(())
}

fn retry_source_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            reqwest::StatusCode::UNAUTHORIZED
                | reqwest::StatusCode::REQUEST_TIMEOUT
                | reqwest::StatusCode::TOO_MANY_REQUESTS
        )
}

async fn source_done_once(api: &ApiClient, created: &Created, key: &str) -> Result<Option<Value>> {
    match submit(api, created, key).await {
        Ok(value) => {
            let status: Status =
                serde_json::from_value(value.clone()).context("invalid build status")?;
            ensure!(
                status.build_id == created.build_id && !status.state.is_empty(),
                "the Nix backend returned a different build status"
            );
            Ok((status.state != "receiving" || status.ending.is_some()).then_some(value))
        }
        Err(error)
            if rejection_code(&error) == Some("source_incomplete") || is_transient(&error) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

async fn confirm_source(api: &ApiClient, created: &Created, key: &str) -> Result<Value> {
    loop {
        if let Some(value) = source_done_once(api, created, key).await? {
            return Ok(value);
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Read build `id` until it ends or `wait` is over, printing its new output
/// and its state changes to standard error.
pub(super) async fn follow(api: &ApiClient, id: Uuid, wait: Option<Duration>) -> Result<Outcome> {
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
                anyhow::bail!(
                    "build {id} goes on; `ghost nixos build --follow {id}` follows it, `ghost nixos cancel {id}` ends it"
                );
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
        "POST",
        &format!("/builds/{build}/cancel"),
        Some(&json!({})),
        &crate::fresh_idempotency_key(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tier_reads_as_its_score() {
        for (key, name) in [
            ("2k", "≥ 2,000"),
            ("12k", "≥ 12,000"),
            ("24k", "≥ 24,000"),
            ("64k", "≥ 64,000"),
            ("k", "k"),
            ("large", "large"),
            ("", ""),
        ] {
            assert_eq!(tier_name(key), name);
        }
    }

    #[test]
    fn a_public_build_names_its_release() {
        let generation = Uuid::from_u128(7);
        let public = Status {
            instance_id: Some(Uuid::nil()),
            generation_id: generation,
            ..Status::default()
        };
        assert_eq!(public.receipt()["release_id"], json!(generation));
        for instance_id in [Some(Uuid::from_u128(1)), None] {
            let private = Status {
                instance_id,
                generation_id: generation,
                ..Status::default()
            };
            assert!(private.receipt().get("release_id").is_none());
        }
    }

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

    #[test]
    fn a_source_receipt_names_an_https_object_once() {
        let id = Uuid::now_v7();
        let receipt = |url| SourceUpload {
            url,
            token: "a".to_owned(),
        };
        assert!(
            receipt(format!("https://node.example:5443/v1/sources/{id}"))
                .url(id)
                .is_ok()
        );
        for url in [
            format!("http://node.example/v1/sources/{id}"),
            format!("https://user@node.example/v1/sources/{id}"),
            format!("https://node.example/v1/sources/{id}?redirect=1"),
            format!("https://node.example/v1/sources/{id}#fragment"),
            format!("https://node.example/v1/sources/{}", Uuid::nil()),
        ] {
            assert!(receipt(url).url(id).is_err());
        }
    }

    #[tokio::test]
    async fn a_node_receipt_must_match_the_uploaded_source() {
        let id = Uuid::now_v7();
        let digest = [42; 32];
        let body = json!({"id": id, "sha256": digest, "bytes": 10}).to_string();
        let incomplete =
            json!({"id": id, "sha256": digest, "bytes": 10, "complete": false}).to_string();
        let (url, requests) =
            crate::tests::canned_server(vec![(200, body.clone()), (200, body), (200, incomplete)])
                .await;
        let client = reqwest::Client::new();
        let valid = client.put(&url).body("0123456789").send().await.unwrap();
        check_source_receipt(valid, id, digest, 10).await.unwrap();
        let wrong = client.put(&url).body("0123456789").send().await.unwrap();
        assert!(check_source_receipt(wrong, id, digest, 9).await.is_err());
        let incomplete = client.put(&url).body("0123456789").send().await.unwrap();
        assert!(
            check_source_receipt(incomplete, id, digest, 10)
                .await
                .is_err()
        );
        assert_eq!(requests.lock().unwrap()[0].1, b"0123456789");
    }

    #[tokio::test]
    async fn a_truncated_success_receipt_is_a_transport_failure() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 512];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read != 0);
                request.extend_from_slice(&buffer[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n{")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let response = reqwest::Client::new().put(url).send().await.unwrap();
        let error = check_source_receipt(response, Uuid::now_v7(), [42; 32], 10)
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<reqwest::Error>().is_some());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn an_unconfirmed_source_retries_metadata_on_the_primary() {
        let id = Uuid::now_v7();
        let incomplete = json!({"code": "source_incomplete", "message": "pending"});
        let queued = json!({"build_id": id, "state": "queued"});
        let (url, requests) = crate::tests::canned_server(vec![
            (409, incomplete.to_string()),
            (200, queued.to_string()),
        ])
        .await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let created: Created = serde_json::from_value(
            json!({"build_id": id, "state": "receiving", "chunk_bytes": 1_048_576}),
        )
        .unwrap();
        assert_eq!(
            confirm_source(&api, &created, "remote-fixture-key-01")
                .await
                .unwrap(),
            queued
        );
        assert_eq!(
            crate::tests::request_lines(&requests),
            [
                format!("POST /api/mut/v1/apps/nix/builds/{id}/source/done"),
                format!("POST /api/mut/v1/apps/nix/builds/{id}/source/done"),
            ]
        );
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .all(|(_, body)| body == b"{}")
        );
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
        submit(&api, &created, "remote-fixture-key-01")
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

    #[tokio::test]
    async fn both_remote_builds_send_their_filters_and_time_limit() {
        #[derive(clap::Parser)]
        struct RemoteCli {
            #[command(flatten)]
            remote: RemoteArgs,
        }
        let provider = Uuid::from_u128(9);
        let options = <RemoteCli as clap::Parser>::try_parse_from([
            "build",
            "--provider",
            &provider.to_string(),
            "--location",
            "eu",
            "--max-time",
            "90m",
        ])
        .unwrap();
        let id = Uuid::now_v7();
        let created = json!({"build_id": id, "state": "queued", "chunk_bytes": 1_048_576});
        let queued = json!({"build_id": id, "state": "queued"});
        let (url, requests) = crate::tests::canned_server(vec![
            (201, created.to_string()),
            (200, queued.to_string()),
            (201, created.to_string()),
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
        build(
            &api,
            Uuid::now_v7(),
            &args,
            &options.remote,
            "remote-fixture-key-03",
            Some(Duration::ZERO),
        )
        .await
        .unwrap();
        public_build(
            &api,
            "github:org/repo/0123456789abcdef0123456789abcdef01234567#packages.x86_64-linux.a",
            &options.remote,
            "remote-fixture-key-04",
            Some(Duration::ZERO),
        )
        .await
        .unwrap();
        let requests = requests.lock().unwrap();
        for create in [0, 2] {
            let body: Value = serde_json::from_slice(&requests[create].1).unwrap();
            assert_eq!(body["providers"], json!([provider]), "{body}");
            assert_eq!(body["locations"], json!(["europe"]), "{body}");
            assert_eq!(body["max_seconds"], 5_400, "{body}");
        }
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
