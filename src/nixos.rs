mod archive;
mod automation;
mod build;
mod builder;
mod public;
mod remote;

use std::{path::PathBuf, time::Duration};

use anyhow::{Context as _, Result, ensure};
use clap::{Args, Subcommand};
use ghostrack_client_api::{
    api::CreateInstanceSnapshot,
    flake_ref,
    website::{CreateInstanceSnapshotRequest, JobAccepted, JobState},
};
use reqwest::{Client, Url, redirect};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    ApiClient, InstanceReference, InstanceUse, JobUnsuccessful, MutationKey, ProviderReference,
    api::{is_transient, rejection},
    fresh_idempotency_key, parse_idempotency_key, parse_instance_reference, parse_provider,
    placement::trusted_providers,
    resolve_instance, wait_for_job,
};

/// A Deploy key's secret (item 375): what `deploy`, `build`, `status`,
/// `rollback` and `cancel` send instead of signing with the account key.
pub(crate) const DEPLOY_KEY_ENV: &str = "GHOST_DEPLOY_KEY";

/// The help line of the commands a Deploy key runs.
const DEPLOY_KEY_HELP: &str =
    "With GHOST_DEPLOY_KEY set, it uses that Deploy key instead of the account key.";

#[derive(Subcommand)]
pub(crate) enum NixosCommand {
    /// Compare a build made on this machine with the instance's active
    /// system. It always builds locally.
    Diff {
        /// ID of the GhostRack NixOS instance.
        instance: Uuid,
        #[command(flatten)]
        flake: FlakeArgs,
    },
    /// Build on a GhostRack builder (or here with --local) and deploy the
    /// generation.
    #[command(after_help = DEPLOY_KEY_HELP)]
    Deploy {
        /// Instance ID or name. With a Deploy key, use the ID.
        #[arg(value_name = "INSTANCE", value_parser = parse_instance_reference)]
        instance: InstanceReference,
        #[command(flatten)]
        build: BuildArgs,
        /// Build on a GhostRack builder: the default.
        #[arg(long, hide = true)]
        remote: bool,
        /// Build on this machine and upload the generation.
        #[arg(
            long,
            conflicts_with_all = ["remote", "tier", "max_time", "providers", "locations", "flake_ref"]
        )]
        local: bool,
        #[command(flatten)]
        remote_args: remote::RemoteArgs,
        /// Take and wait for an instance disk snapshot before queueing the deploy.
        #[arg(long)]
        snapshot: bool,
        /// JSON file containing health check settings.
        #[arg(long)]
        health: Option<PathBuf>,
        #[command(flatten)]
        queue: QueueArgs,
    },
    /// Deploy an earlier retained generation.
    #[command(after_help = DEPLOY_KEY_HELP)]
    Rollback {
        /// ID of the instance to roll back.
        instance: Uuid,
        /// ID of the retained generation to apply.
        generation: Uuid,
        /// JSON file containing health check settings. Defaults to the
        /// generation's settings when it was last deployed.
        #[arg(long)]
        health: Option<PathBuf>,
        #[command(flatten)]
        queue: QueueArgs,
    },
    /// Read the recorded outcome of an exact deployment job.
    #[command(after_help = DEPLOY_KEY_HELP)]
    Status {
        /// ID of the instance the deployment belongs to.
        instance: Uuid,
        /// Job ID returned when the deployment was queued.
        job: Uuid,
    },
    /// Build on a GhostRack builder and keep the generation in the
    /// instance's cache, or with --public in the public cache.
    #[command(after_help = DEPLOY_KEY_HELP)]
    Build {
        #[command(flatten)]
        build: BuildTarget,
        #[command(flatten)]
        remote: remote::RemoteArgs,
        /// Signed request key. Generated when omitted.
        #[arg(long, value_parser = parse_idempotency_key)]
        idempotency_key: Option<String>,
        /// Maximum time to follow the build. Use 0 to print its receipt.
        #[arg(long, default_value_t = 10_800, value_parser = clap::value_parser!(u64).range(0..=50_400))]
        wait_seconds: u64,
    },
    /// End a remote build. The seconds it used are charged.
    #[command(after_help = DEPLOY_KEY_HELP)]
    Cancel {
        /// ID of the build.
        build: Uuid,
    },
    /// Your releases in the public cache: list, pin, unpin and delete
    /// them.
    Public {
        #[command(subcommand)]
        command: public::PublicCommand,
    },
    /// Follow a public source and deploy new NixOS generations.
    Automation {
        #[command(subcommand)]
        command: automation::DeploymentCommand,
    },
    /// Show or set the providers remote builds may run on.
    Providers {
        /// Provider aliases or IDs, comma-separated.
        #[arg(
            long,
            value_name = "PROVIDER",
            value_delimiter = ',',
            value_parser = parse_provider,
            conflicts_with = "clear"
        )]
        set: Option<Vec<ProviderReference>>,
        /// Allow any provider.
        #[arg(long)]
        clear: bool,
    },
    /// A remote build's steps on its builder.
    #[command(hide = true, version)]
    Builder {
        #[command(subcommand)]
        command: builder::BuilderCommand,
    },
}

#[derive(Args)]
pub(crate) struct FlakeArgs {
    /// Local directory with flake.nix and flake.lock; DIR#NAME names the
    /// configuration.
    #[arg(long, default_value = ".")]
    flake: String,
    /// Name under nixosConfigurations. Without it, the flake's only one.
    #[arg(long)]
    configuration: Option<String>,
}

#[derive(Args)]
pub(crate) struct BuildArgs {
    #[command(flatten)]
    flake: FlakeArgs,
    /// A public hosted flake the builder fetches: github:OWNER/REPO[/REV]#NAME,
    /// or gitlab:, sourcehut: or git+https: with #NAME.
    #[arg(long, conflicts_with = "flake")]
    flake_ref: Option<String>,
}

/// What `ghost nixos build` builds: an instance's configuration, from a
/// local flake or a hosted one, or a public build's output (item 349a).
#[derive(Args)]
pub(crate) struct BuildTarget {
    /// ID of the GhostRack NixOS instance.
    #[arg(required_unless_present_any = ["public", "follow"])]
    instance: Option<Uuid>,
    /// Local directory with flake.nix and flake.lock; DIR#NAME names the
    /// configuration.
    #[arg(long, default_value = ".", conflicts_with = "public")]
    flake: String,
    /// Name under nixosConfigurations. Without it, the flake's only one.
    #[arg(long, conflicts_with = "public")]
    configuration: Option<String>,
    /// A public hosted flake the builder fetches: github:OWNER/REPO[/REV]#NAME,
    /// or gitlab:, sourcehut: or git+https: with #NAME.
    #[arg(long, conflicts_with_all = ["flake", "public"])]
    flake_ref: Option<String>,
    /// Build into the public cache: REF#OUTPUT, the reference at a commit,
    /// OUTPUT packages.x86_64-linux.NAME, devShells.x86_64-linux.NAME,
    /// checks.x86_64-linux.NAME or
    /// nixosConfigurations.NAME.config.system.build.toplevel.
    #[arg(long, conflicts_with = "instance")]
    public: Option<String>,
    /// Follow a build started earlier, by its ID, until it ends.
    #[arg(
        long,
        conflicts_with_all = [
            "instance", "public", "flake_ref", "configuration", "tier", "max_time", "providers",
            "locations",
        ]
    )]
    follow: Option<Uuid>,
}

impl BuildTarget {
    /// The instance build these arguments name; `None` for a public one.
    fn instance(&self) -> Option<(Uuid, BuildArgs)> {
        Some((
            self.instance?,
            BuildArgs {
                flake: FlakeArgs {
                    flake: self.flake.clone(),
                    configuration: self.configuration.clone(),
                },
                flake_ref: self.flake_ref.clone(),
            },
        ))
    }
}

/// A local flake directory and the configuration named for it, if any.
pub(super) struct LocalFlake {
    pub instance: Uuid,
    pub directory: PathBuf,
    pub configuration: Option<String>,
}

impl FlakeArgs {
    /// The directory and the configuration `--flake DIR#NAME` and
    /// `--configuration` name; refused when they name two.
    pub(super) fn local(&self, instance: Uuid) -> Result<LocalFlake> {
        let (directory, named) = flake_ref::split_configuration(&self.flake);
        let configuration = one_configuration(named, self.configuration.as_deref())?;
        Ok(LocalFlake {
            instance,
            directory: PathBuf::from(if directory.is_empty() { "." } else { directory }),
            configuration,
        })
    }
}

/// The configuration a `#NAME` and a `--configuration` name together.
fn one_configuration(fragment: Option<&str>, option: Option<&str>) -> Result<Option<String>> {
    match (fragment, option) {
        (Some(fragment), Some(option)) if fragment != option => {
            anyhow::bail!("#{fragment} and --configuration {option} name two configurations")
        }
        (fragment, option) => Ok(fragment.or(option).map(str::to_owned)),
    }
}

#[derive(Args)]
pub(crate) struct QueueArgs {
    /// Signed request key. Generated when omitted.
    #[arg(long, value_parser = parse_idempotency_key)]
    idempotency_key: Option<String>,
    /// Maximum time to follow the job. Use 0 to print its queue receipt.
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(0..=3600))]
    wait_seconds: u64,
}

#[derive(Deserialize)]
struct Active {
    generation_id: Option<Uuid>,
    last_safe_generation_id: Option<Uuid>,
    root_path: Option<String>,
    unsettled_job_id: Option<Uuid>,
    reconciliation_gap: Option<i64>,
}

fn path(instance: Uuid, suffix: &str) -> String {
    format!("/deployments/instances/{instance}/{suffix}")
}

async fn active(api: &ApiClient, instance: Uuid) -> Result<Active> {
    let value = api
        .app("nix", "GET", &path(instance, "active"), None, None)
        .await?;
    Ok(serde_json::from_value(value)?)
}

/// The Deploy key in `GHOST_DEPLOY_KEY`, if set: `ghd_` and 43 base64url
/// characters.
fn deploy_key() -> Result<Option<Zeroizing<String>>> {
    let secret = match std::env::var(DEPLOY_KEY_ENV) {
        Ok(secret) => Zeroizing::new(secret),
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{DEPLOY_KEY_ENV} must be valid UTF-8")
        }
    };
    ensure!(
        valid_deploy_key(&secret),
        "{DEPLOY_KEY_ENV} must be a Deploy key: ghd_ followed by 43 characters"
    );
    Ok(Some(secret))
}

fn valid_deploy_key(secret: &str) -> bool {
    secret.strip_prefix("ghd_").is_some_and(|encoded| {
        encoded.len() == 43
            && encoded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

/// The client `command` runs with: with `GHOST_DEPLOY_KEY` set, a command a
/// Deploy key runs sends it instead of signing, and needs no account key;
/// what it cannot do is refused before any request. Every other command
/// ignores it.
///
/// # Errors
///
/// The variable is not a Deploy key, or the command asks for what only the
/// account key does.
pub(crate) fn api_for(api: ApiClient, command: &NixosCommand) -> Result<ApiClient> {
    if matches!(
        command,
        NixosCommand::Diff { .. } | NixosCommand::Providers { .. } | NixosCommand::Builder { .. }
    ) {
        return Ok(api);
    }
    client_with(api, command, deploy_key()?)
}

/// The option of `command` only the account key may use, if any.
fn needs_account_key(command: &NixosCommand) -> Option<&'static str> {
    match command {
        NixosCommand::Deploy {
            local, snapshot, ..
        } => (*local || *snapshot).then_some(if *local { "--local" } else { "--snapshot" }),
        NixosCommand::Build { build, .. } => build.public.is_some().then_some("--public"),
        NixosCommand::Public { .. } => Some("nixos public"),
        NixosCommand::Automation { .. } => Some("nixos automation"),
        NixosCommand::Rollback { .. }
        | NixosCommand::Status { .. }
        | NixosCommand::Cancel { .. }
        | NixosCommand::Diff { .. }
        | NixosCommand::Providers { .. }
        | NixosCommand::Builder { .. } => None,
    }
}

fn client_with(
    api: ApiClient,
    command: &NixosCommand,
    key: Option<Zeroizing<String>>,
) -> Result<ApiClient> {
    let Some(key) = key else {
        return Ok(api);
    };
    if let Some(option) = needs_account_key(command) {
        anyhow::bail!("{option} needs the account key; unset {DEPLOY_KEY_ENV} to use it");
    }
    if matches!(
        command,
        NixosCommand::Deploy {
            instance: InstanceReference::Name(_),
            ..
        }
    ) {
        anyhow::bail!(
            "use the instance ID with a Deploy key, or unset {DEPLOY_KEY_ENV} to use the account key"
        );
    }
    Ok(api.with_app_bearer(key))
}

pub(crate) async fn execute(api: &ApiClient, command: &NixosCommand) -> Result<Value> {
    match command {
        NixosCommand::Diff { instance, flake } => {
            let local = flake.local(*instance)?;
            let prior = active(api, local.instance).await?;
            let (locked, name) = build::resolve(&local).await?;
            let candidate = build::local(locked, &name).await?;
            let mut result =
                build::diff(api, local.instance, prior.root_path.as_deref(), &candidate).await?;
            result["reconciliation_gap"] = json!(prior.reconciliation_gap);
            Ok(result)
        }
        NixosCommand::Deploy {
            instance,
            build,
            // Building remotely is the default; the flag stays for scripts.
            remote: _,
            local,
            remote_args,
            snapshot,
            health,
            queue,
        } => {
            let instance = resolve_instance(api, instance, InstanceUse::Change).await?;
            let remote = (!*local).then_some(remote_args);
            deploy(
                api,
                instance,
                build,
                remote,
                *snapshot,
                health.as_deref(),
                queue,
            )
            .await
        }
        NixosCommand::Rollback {
            instance,
            generation,
            health,
            queue,
        } => {
            let prior = active(api, *instance).await?;
            let mut body = json!({"generation_id": generation, "expected_active_generation_id": prior.last_safe_generation_id.or(prior.generation_id)});
            if let Some(path) = health {
                body["health"] = read_health(path).await?;
            }
            queue_job(api, *instance, "rollback", &body, queue, &queue_key(queue)).await
        }
        NixosCommand::Status { instance, job } => status(api, *instance, *job).await,
        NixosCommand::Build {
            build,
            remote,
            idempotency_key,
            wait_seconds,
        } => {
            let key = idempotency_key
                .clone()
                .unwrap_or_else(fresh_idempotency_key);
            let wait = Some(Duration::from_secs(*wait_seconds));
            let outcome = match (build.follow, build.instance(), &build.public) {
                (Some(id), _, _) => remote::follow(api, id, wait).await?,
                (None, Some((instance, build)), _) => {
                    remote::build(api, instance, &build, remote, &key, wait)
                        .await?
                        .0
                }
                (None, None, Some(public)) => {
                    remote::public_build(api, public, remote, &key, wait).await?
                }
                (None, None, None) => anyhow::bail!("name the instance, or --public"),
            };
            match outcome {
                remote::Outcome::Done(status) => Ok(status.receipt()),
                remote::Outcome::Running(receipt) => Ok(receipt),
            }
        }
        NixosCommand::Cancel { build } => remote::cancel(api, *build).await,
        NixosCommand::Public { command } => public::execute(api, command).await,
        NixosCommand::Automation { command } => automation::deployment(api, command).await,
        NixosCommand::Providers { set, clear } => {
            trusted_providers(api, "nix", "/builds/settings", set.as_deref(), *clear).await
        }
        NixosCommand::Builder { command } => builder::execute(command).await,
    }
}

async fn deploy(
    api: &ApiClient,
    instance: Uuid,
    args: &BuildArgs,
    remote: Option<&remote::RemoteArgs>,
    snapshot: bool,
    health: Option<&std::path::Path>,
    queue: &QueueArgs,
) -> Result<Value> {
    let prior = active(api, instance).await?;
    if let Some(job) = prior.unsettled_job_id {
        anyhow::bail!("deployment {job} is still unsettled");
    }
    let health = match health {
        Some(path) => read_health(path).await?,
        None => json!({}),
    };
    let key = queue_key(queue);
    let (generation, revision) = match remote {
        // Built on a builder, its generation already in the cache.
        Some(remote) => match remote::build(api, instance, args, remote, &key, None).await? {
            (remote::Outcome::Done(status), revision) => (status.generation_id, revision),
            (remote::Outcome::Running(_), _) => {
                anyhow::bail!("the remote build did not end")
            }
        },
        None => upload_local(api, &args.flake.local(instance)?, &key).await?,
    };
    let snapshot_id = if snapshot {
        Some(create_snapshot(api, instance, &key).await?)
    } else {
        None
    };
    let body = json!({
        "generation_id": generation,
        "expected_active_generation_id": prior.last_safe_generation_id.or(prior.generation_id),
        "snapshot_id": snapshot_id,
        "flake_revision": revision,
        "health": health,
    });
    queue_job(api, instance, "deploy", &body, queue, &key).await
}

/// Build `args` here and upload its generation: its ID and the flake's
/// revision.
async fn upload_local(
    api: &ApiClient,
    args: &LocalFlake,
    key: &str,
) -> Result<(Uuid, Option<String>)> {
    let (locked, name) = build::resolve(args).await?;
    let candidate = build::local(locked, &name).await?;
    let digest = Sha256::digest(format!(
        "ghostrack/nixos/generation/v1/{}/{key}",
        args.instance
    ));
    let generation = uuid::Builder::from_random_bytes(digest[..16].try_into()?).into_uuid();
    let client = client()?;
    let archive = archive::prepare(&client, &candidate, key).await?;
    let body = json!({
        "generation_id": generation,
        "root_path": candidate.root,
        "manifest_sha256": archive.manifest_sha256,
        "source_sha256": archive.source_sha256,
    });
    let register_key = derived_key("upload", key);
    app_mutation(
        api,
        "POST",
        &format!("/cache/instances/{}/uploads", args.instance),
        Some(&body),
        &register_key,
    )
    .await?;
    archive.upload(api, &client, generation).await?;
    Ok((generation, candidate.revision))
}

async fn read_health(path: &std::path::Path) -> Result<Value> {
    let bytes = tokio::fs::read(path)
        .await
        .context("read health settings")?;
    ensure!(bytes.len() <= 8192, "health settings exceed 8 KiB");
    serde_json::from_slice::<Value>(&bytes).context("read JSON health settings")
}

async fn create_snapshot(api: &ApiClient, instance: Uuid, key: &str) -> Result<Uuid> {
    let key = derived_key("snapshot", key);
    let mutation = MutationKey {
        retry: format!("`ghost instance snapshot create {instance} --idempotency-key {key}`"),
        key,
    };
    let accepted: JobAccepted = api
        .write_retryable(
            &CreateInstanceSnapshot {
                instance_id: instance,
            },
            &CreateInstanceSnapshotRequest::default(),
            &mutation,
        )
        .await?;
    let job = tokio::time::timeout(
        Duration::from_mins(8),
        wait_for_job(api, accepted.job_id, remote::POLL, false),
    )
    .await
    .with_context(|| format!("snapshot job {} is still unresolved", accepted.job_id))??;
    ensure!(
        job.state == JobState::Succeeded,
        "snapshot job {} ended as {:?}",
        accepted.job_id,
        job.state
    );
    Ok(accepted.resource_id)
}

fn derived_key(domain: &str, key: &str) -> String {
    format!("nixos-{domain}-{:x}", Sha256::digest(key))
}

fn queue_key(args: &QueueArgs) -> String {
    args.idempotency_key
        .clone()
        .unwrap_or_else(fresh_idempotency_key)
}

/// Send the signed app mutation `verb` `target` with `body` (none for a
/// `DELETE`) under `key`, again under the same key after a transient
/// failure, twice at most.
async fn app_mutation(
    api: &ApiClient,
    verb: &str,
    target: &str,
    body: Option<&Value>,
    key: &str,
) -> Result<Value> {
    for delay in [1, 2] {
        match api.app("nix", verb, target, body, Some(key)).await {
            Err(error) if is_transient(&error) => {
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            result => return result,
        }
    }
    api.app("nix", verb, target, body, Some(key)).await
}

async fn queue_job(
    api: &ApiClient,
    instance: Uuid,
    operation: &str,
    body: &Value,
    args: &QueueArgs,
    key: &str,
) -> Result<Value> {
    let target = path(instance, operation);
    let receipt = match app_mutation(api, "POST", &target, Some(body), key).await {
        Ok(receipt) => receipt,
        Err(error) if is_transient(&error) => {
            return Ok(json!({
                "phase": "unknown", "settled": false, "job_id": null,
                "retry": {"app":"nix", "method":"POST", "target":target, "body":body, "idempotency_key":key},
            }));
        }
        Err(error) => return Err(error),
    };
    let job = serde_json::from_value::<Uuid>(receipt["job_id"].clone())
        .context("deployment receipt has no job ID")?;
    if args.wait_seconds == 0 {
        return Ok(receipt);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(args.wait_seconds);
    let mut observed = receipt;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, status(api, instance, job)).await {
            Ok(Ok(result)) => {
                if result["settled"].as_bool() == Some(true) {
                    return settled_job(result, job);
                }
                observed = result;
            }
            Ok(Err(error))
                if is_transient(&error)
                    || rejection(&error).is_some_and(|answer| answer.status == 404) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => break,
        }
        tokio::time::sleep_until((tokio::time::Instant::now() + remote::POLL).min(deadline)).await;
    }
    Ok(
        json!({"job_id":job, "phase":"unknown", "settled":false, "last_observed":observed, "status_target":path(instance, &format!("jobs/{job}"))}),
    )
}

fn settled_job(outcome: Value, job: Uuid) -> Result<Value> {
    let phase = outcome["phase"].as_str().unwrap_or("unknown");
    if phase == "committed" {
        return Ok(outcome);
    }
    let detail = outcome["failure"]["detail"]
        .as_str()
        .filter(|detail| !detail.is_empty());
    let message = match (outcome["failure"]["stage"].as_str(), detail) {
        (Some(stage), Some(detail)) => {
            format!("deployment {job} ended {phase} ({stage}: {detail})")
        }
        (Some(stage), None) => format!("deployment {job} ended {phase} ({stage})"),
        (None, _) => format!("deployment {job} ended {phase}"),
    };
    Err(JobUnsuccessful {
        snapshot: outcome,
        message,
    }
    .into())
}

async fn status(api: &ApiClient, instance: Uuid, job: Uuid) -> Result<Value> {
    api.app(
        "nix",
        "GET",
        &path(instance, &format!("jobs/{job}")),
        None,
        None,
    )
    .await
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .redirect(redirect::Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(8))
        .build()?)
}

fn https_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("invalid HTTPS URL returned by Nix app")?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid HTTPS URL returned by Nix app"
    );
    Ok(url)
}

#[derive(Deserialize)]
struct CacheCredential {
    url: String,
    public_key_url: String,
    login: String,
    #[serde(deserialize_with = "password")]
    password: Zeroizing<String>,
}

fn password<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[derive(clap::Parser)]
    struct Probe {
        #[command(subcommand)]
        command: NixosCommand,
    }

    const INSTANCE: &str = "0199a0b0-0000-7000-8000-000000000001";

    fn parse(args: &[&str]) -> Result<NixosCommand, clap::Error> {
        Probe::try_parse_from(["nixos"].iter().chain(args)).map(|probe| probe.command)
    }

    #[test]
    fn deploy_builds_remotely_unless_local() {
        let Ok(NixosCommand::Deploy {
            instance,
            local,
            build,
            ..
        }) = parse(&["deploy", INSTANCE])
        else {
            panic!("deploy parses");
        };
        assert_eq!(instance, InstanceReference::Id(INSTANCE.parse().unwrap()));
        assert!(!local);
        assert_eq!(build.flake.flake, ".");
        assert!(build.flake.configuration.is_none() && build.flake_ref.is_none());
        // --remote stays accepted.
        assert!(matches!(
            parse(&["deploy", INSTANCE, "--remote", "--tier", "4k"]),
            Ok(NixosCommand::Deploy { local: false, .. })
        ));
        assert!(matches!(
            parse(&["deploy", INSTANCE, "--local", "--flake", "./site#web"]),
            Ok(NixosCommand::Deploy { local: true, .. })
        ));
        for refused in [
            &["--local", "--tier", "4k"][..],
            &["--local", "--max-time", "30"],
            &["--local", "--provider", "gh-abcdefgh"],
            &["--local", "--location", "de"],
            &["--local", "--flake-ref", "github:org/repo#web"],
        ] {
            let mut args = vec!["deploy", INSTANCE];
            args.extend_from_slice(refused);
            assert!(parse(&args).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn deploy_accepts_an_instance_name() {
        let Ok(NixosCommand::Deploy { instance, .. }) = parse(&["deploy", "Web-1.Example"]) else {
            panic!("deploy parses");
        };
        assert_eq!(instance, InstanceReference::Name("web-1.example".into()));
    }

    #[test]
    fn a_hosted_flake_excludes_a_local_directory() {
        for command in ["build", "deploy"] {
            assert!(
                parse(&[
                    command,
                    INSTANCE,
                    "--flake",
                    "./site",
                    "--flake-ref",
                    "github:o/r#web"
                ])
                .is_err()
            );
            assert!(parse(&[command, INSTANCE, "--flake-ref", "github:o/r#web"]).is_ok());
        }
        // Diff builds here: no hosted flake.
        assert!(parse(&["diff", INSTANCE, "--flake-ref", "github:o/r#web"]).is_err());
    }

    #[test]
    fn a_public_build_names_no_instance_and_no_local_flake() {
        let output =
            "github:o/r/0123456789abcdef0123456789abcdef01234567#packages.x86_64-linux.hello";
        let Ok(NixosCommand::Build { build, .. }) =
            parse(&["build", "--public", output, "--tier", "4k"])
        else {
            panic!("a public build parses");
        };
        assert!(build.instance().is_none());
        assert_eq!(build.public.as_deref(), Some(output));
        for refused in [
            &["build", INSTANCE, "--public", output][..],
            &["build", "--public", output, "--flake", "./site"],
            &["build", "--public", output, "--flake-ref", "github:o/r#web"],
            &["build", "--public", output, "--configuration", "web"],
            &["build"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        let Ok(NixosCommand::Build { build, .. }) = parse(&["build", INSTANCE]) else {
            panic!("an instance build parses");
        };
        let (instance, build) = build.instance().expect("an instance build");
        assert_eq!(instance, INSTANCE.parse::<Uuid>().unwrap());
        assert_eq!(build.flake.flake, ".");
    }

    #[test]
    fn a_build_is_followed_by_its_id_alone() {
        let id = job_id();
        let Ok(NixosCommand::Build { build, .. }) =
            parse(&["build", "--follow", id, "--wait-seconds", "60"])
        else {
            panic!("--follow parses");
        };
        assert_eq!(build.follow, Some(id.parse::<Uuid>().unwrap()));
        let output =
            "github:o/r/0123456789abcdef0123456789abcdef01234567#packages.x86_64-linux.hello";
        for refused in [
            &["build", "--follow", id, INSTANCE][..],
            &["build", "--follow", id, "--public", output],
            &["build", "--follow", id, "--flake-ref", "github:o/r#web"],
            &["build", "--follow", id, "--configuration", "web"],
            &["build", "--follow", id, "--tier", "4k"],
            &["build", "--follow", id, "--location", "de"],
            &["build", "--follow", "not-an-id"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_local_directory_names_its_configuration_once() {
        let args = |flake: &str, configuration: Option<&str>| FlakeArgs {
            flake: flake.into(),
            configuration: configuration.map(str::to_owned),
        };
        let instance = Uuid::nil();
        let local = args("./site#web", None).local(instance).unwrap();
        assert_eq!(local.directory, PathBuf::from("./site"));
        assert_eq!(local.configuration.as_deref(), Some("web"));
        let local = args("#web", Some("web")).local(instance).unwrap();
        assert_eq!(local.directory, PathBuf::from("."));
        let local = args(".", None).local(instance).unwrap();
        assert_eq!(local.configuration, None);
        assert!(args("./site#a", Some("b")).local(instance).is_err());
    }

    #[tokio::test]
    async fn deploy_uses_the_instance_id_in_the_active_lookup() {
        use crate::tests::{canned_server, listed_instance, request_lines};

        let instance = INSTANCE.parse::<Uuid>().unwrap();
        let job = Uuid::now_v7();
        for reference in ["web-1", INSTANCE] {
            let mut responses = Vec::new();
            let mut expected = Vec::new();
            if reference == "web-1" {
                let list = json!([listed_instance(instance, reference, "running", 1)]);
                responses.push((200, list.to_string()));
                expected.push("GET /v1/instances".to_owned());
            }
            responses.push((200, json!({"unsettled_job_id": job}).to_string()));
            expected.push(format!(
                "GET /v1/apps/nix/deployments/instances/{instance}/active"
            ));
            let (url, received) = canned_server(responses).await;
            let api = ApiClient::new(
                &url,
                Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
            )
            .unwrap();
            let command = parse(&["deploy", reference]).unwrap();
            let error = execute(&api, &command).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("deployment {job} is still unsettled")
            );
            assert_eq!(request_lines(&received), expected);
        }
    }

    #[tokio::test]
    async fn deploy_refuses_an_ambiguous_name_before_looking_up_a_deployment() {
        use crate::tests::{canned_server, listed_instance, request_lines};

        let (newer, older) = (Uuid::now_v7(), Uuid::now_v7());
        let list = json!([
            listed_instance(newer, "web-1", "running", 1),
            listed_instance(older, "web-1", "stopped", 2),
        ]);
        let (url, received) = canned_server(vec![(200, list.to_string())]).await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let command = parse(&["deploy", "web-1", "--snapshot"]).unwrap();
        let error = execute(&api, &command).await.unwrap_err();
        assert_eq!(
            crate::error_output(&error)["error"]["code"],
            "instance_name_ambiguous"
        );
        assert!(error.to_string().contains(&newer.to_string()));
        assert!(error.to_string().contains(&older.to_string()));
        assert_eq!(request_lines(&received), ["GET /v1/instances"]);
    }

    #[tokio::test]
    async fn an_uncertain_deploy_snapshot_can_be_retried_with_its_instance_and_key() {
        use crate::tests::{canned_server_recording_heads, request_lines};

        let instance = Uuid::now_v7();
        let deploy_key = "nixos-fixture-key";
        let snapshot_key = derived_key("snapshot", deploy_key);
        let (url, received, heads) =
            canned_server_recording_heads(vec![(503, String::new(), String::new())]).await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let error = create_snapshot(&api, instance, deploy_key)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "this exact mutation may be retried with `ghost instance snapshot create {instance} --idempotency-key {snapshot_key}`"
            )
        );
        assert_eq!(
            request_lines(&received),
            [format!("POST /api/mut/v1/instances/{instance}/snapshots")]
        );
        assert!(
            heads.lock().unwrap()[0]
                .lines()
                .any(|line| line == format!("idempotency-key: {snapshot_key}"))
        );
    }

    #[tokio::test]
    async fn a_deploy_snapshot_job_is_read_5_s_apart() {
        use crate::tests::{canned_server, job_json};

        let resource = Uuid::now_v7();
        let accepted = JobAccepted {
            job_id: Uuid::nil(),
            resource_id: resource,
            status_url: String::new(),
            delete_at: None,
            shrinks_disk_to_bytes: None,
        };
        let (url, _) = canned_server(vec![
            (202, serde_json::to_string(&accepted).unwrap()),
            (200, job_json(JobState::Running, &[], Value::Null)),
            (200, job_json(JobState::Succeeded, &[], Value::Null)),
        ])
        .await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let started = tokio::time::Instant::now();
        let snapshot = create_snapshot(&api, Uuid::now_v7(), "nixos-fixture-key")
            .await
            .unwrap();
        assert_eq!(snapshot, resource);
        assert!(started.elapsed() >= Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_nixos_deployment_wait_retries_replica_lag_and_prints_a_settled_failure() {
        let instance = Uuid::now_v7();
        let job = Uuid::now_v7();
        let generation = Uuid::now_v7();
        let receipt =
            json!({"job_id":job,"generation_id":generation,"phase":"queued","settled":false});
        let failed = json!({"job_id":job,"generation_id":generation,"phase":"rolled_back","settled":true,
                            "failure":{"stage":"systemd","detail":"nginx.service"}});
        let (url, requests) = crate::tests::canned_server(vec![
            (202, receipt.to_string()),
            (404, String::new()),
            (503, String::new()),
            (200, failed.to_string()),
        ])
        .await;
        let api = ApiClient::new(
            &url,
            Some(crate::keys::authentication_identity(&[3; 32]).unwrap()),
        )
        .unwrap();
        let args = QueueArgs {
            idempotency_key: None,
            wait_seconds: 20,
        };
        let started = tokio::time::Instant::now();
        let error = queue_job(
            &api,
            instance,
            "deploy",
            &json!({"generation_id":generation}),
            &args,
            "nixos-fixture-key",
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<JobUnsuccessful>().unwrap().snapshot(),
            &failed
        );
        assert!(
            error
                .to_string()
                .contains("ended rolled_back (systemd: nginx.service)"),
            "{error}"
        );
        assert!(started.elapsed() >= Duration::from_secs(10), "5 s apart");
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        assert!(requests[0].0.starts_with("POST "));
        let exact =
            format!("GET /v1/apps/nix/deployments/instances/{instance}/jobs/{job} HTTP/1.1");
        assert!(requests[1..].iter().all(|(request, _)| request == &exact));
    }

    fn job_id() -> &'static str {
        "0199a0b0-0000-7000-8000-000000000002"
    }

    #[test]
    fn public_commands_name_a_release_and_delete_asks_unless_yes() {
        assert!(matches!(
            parse(&["public", "list"]),
            Ok(NixosCommand::Public {
                command: public::PublicCommand::List { repository: None }
            })
        ));
        let Ok(NixosCommand::Public {
            command: public::PublicCommand::List { repository },
        }) = parse(&["public", "list", "github:org/site"])
        else {
            panic!("a project's releases parse");
        };
        assert_eq!(repository.as_deref(), Some("github:org/site"));
        for action in ["pin", "unpin", "delete"] {
            assert!(parse(&["public", action, job_id()]).is_ok(), "{action}");
            assert!(parse(&["public", action, "web"]).is_err(), "{action}");
            assert!(parse(&["public", action]).is_err(), "{action}");
        }
        assert!(matches!(
            parse(&["public", "delete", job_id(), "--yes"]),
            Ok(NixosCommand::Public {
                command: public::PublicCommand::Delete { yes: true, .. }
            })
        ));
        assert!(parse(&["public", "pin", job_id(), "--yes"]).is_err());
    }

    fn a_deploy_key() -> Zeroizing<String> {
        Zeroizing::new(format!("ghd_{}", "Ab-_9".repeat(8) + "xyz"))
    }

    #[test]
    fn a_deploy_key_is_ghd_and_43_base64url_characters() {
        assert!(valid_deploy_key(a_deploy_key().as_str()));
        for wrong in [
            String::new(),
            "ghd_".to_owned(),
            format!("ghb_{}", "A".repeat(43)),
            format!("ghd_{}", "A".repeat(42)),
            format!("ghd_{}", "A".repeat(44)),
            format!("ghd_{}+", "A".repeat(42)),
        ] {
            assert!(!valid_deploy_key(&wrong), "{wrong}");
        }
    }

    #[test]
    fn a_deploy_key_refuses_what_only_the_account_key_does() {
        let output =
            "github:o/r/0123456789abcdef0123456789abcdef01234567#packages.x86_64-linux.hello";
        let api = || ApiClient::new("http://127.0.0.1:9/", None).unwrap();
        for (args, option) in [
            (&["deploy", INSTANCE, "--local"][..], "--local"),
            (&["deploy", INSTANCE, "--snapshot"], "--snapshot"),
            (&["build", "--public", output], "--public"),
            (&["public", "list"], "nixos public"),
            (&["public", "delete", job_id()], "nixos public"),
        ] {
            let command = parse(args).unwrap();
            assert_eq!(needs_account_key(&command), Some(option));
            let error = client_with(api(), &command, Some(a_deploy_key()))
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                format!("{option} needs the account key; unset GHOST_DEPLOY_KEY to use it")
            );
            // Without a key they run with the account key, as before.
            assert!(client_with(api(), &command, None).is_ok());
        }
        let job = "0199a0b0-0000-7000-8000-000000000002";
        for args in [
            &["deploy", INSTANCE][..],
            &["build", INSTANCE],
            &["status", INSTANCE, job],
            &["rollback", INSTANCE, job],
            &["cancel", job],
        ] {
            let command = parse(args).unwrap();
            assert_eq!(needs_account_key(&command), None, "{args:?}");
        }
    }

    #[test]
    fn a_named_deploy_requires_the_account_key() {
        let command = parse(&["deploy", "web-1"]).unwrap();
        let api = || ApiClient::new("http://127.0.0.1:9/", None).unwrap();
        let error = client_with(api(), &command, Some(a_deploy_key()))
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "use the instance ID with a Deploy key, or unset GHOST_DEPLOY_KEY to use the account key"
        );
        assert!(client_with(api(), &command, None).is_ok());
    }

    #[tokio::test]
    async fn a_deploy_key_is_the_bearer_of_app_requests_and_nothing_is_signed() {
        use ghostrack_client_api::account_auth::{AUTH_KEY_ID_HEADER, REQUEST_SIGNATURE_HEADER};

        let instance = Uuid::now_v7();
        let job = Uuid::now_v7();
        let build = Uuid::now_v7();
        let (url, _, heads) = crate::tests::canned_server_recording_heads(vec![
            (200, String::new(), json!({"job_id": job}).to_string()),
            (200, String::new(), json!({"build_id": build}).to_string()),
        ])
        .await;
        // No account key: a signed request would fail.
        let api = client_with(
            ApiClient::new(&url, None).unwrap(),
            &NixosCommand::Status { instance, job },
            Some(a_deploy_key()),
        )
        .unwrap();
        status(&api, instance, job).await.unwrap();
        remote::cancel(&api, build).await.unwrap();
        let heads = heads.lock().unwrap();
        assert_eq!(heads.len(), 2);
        let bearer = format!("authorization: Bearer {}", a_deploy_key().as_str());
        for head in heads.iter() {
            let lower = head.to_ascii_lowercase();
            assert!(lower.contains(&bearer.to_ascii_lowercase()), "{head}");
            assert!(!lower.contains(AUTH_KEY_ID_HEADER), "{head}");
            assert!(!lower.contains(REQUEST_SIGNATURE_HEADER), "{head}");
        }
        assert!(heads[0].starts_with(&format!(
            "GET /v1/apps/nix/deployments/instances/{instance}/jobs/{job} "
        )));
        assert!(heads[1].starts_with(&format!("POST /api/mut/v1/apps/nix/builds/{build}/cancel ")));
        assert!(heads[1].to_ascii_lowercase().contains("idempotency-key: "));
    }
}
