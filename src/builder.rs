//! Temporary builders use the saved account key or an explicit Build key for
//! the lease API. OpenSSH connects directly to the pinned guest.

use std::{
    ffi::OsString,
    io::Write as _,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Subcommand, ValueEnum};
use reqwest::{
    Method, Response, StatusCode, Url,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::NamedTempFile;
use tokio::{
    process::Command as Process,
    time::{Instant, sleep, timeout},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Cli, Command, Terminal,
    api::{
        http_client_builder, is_transient, parse_base_url, rejection, sign_request, status_error,
    },
    keys::AuthenticationIdentity,
    placement::{LeaseFilterArgs, parse_time_limit},
    pretty::dollars,
};

mod run;
pub use run::run_builder_run;

pub(crate) const BUILD_KEY_ENV: &str = "GHOST_BUILD_KEY";
const LEASES: &str = "v1/builders/leases";
const TIERS: &str = "v1/builders/tiers";
const DIRECT_LEASES: &str = "api/mut/v1/builders/direct-leases";
const MUTATE_LEASES: &str = "api/mut/v1/builders/leases";
const VM_IMAGE: &str = "ghostrack-renter-builder";
const MAX_DURATION_SECONDS: u64 = 43_200;
const MAX_ERROR_BODY: usize = 8 * 1024;
const READINESS_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Subcommand)]
pub(crate) enum BuilderCommand {
    /// Reserve balance and start a fresh builder.
    Start(StartArgs),
    /// Start a builder, run one command on it over SSH and delete it.
    ///
    /// The command's output and exit code are ghost's; ghost's own messages go
    /// to standard error, and its own failures exit 255. Standard input goes
    /// to the command.
    Run(run::RunArgs),
    /// What each builder size costs and reserves now.
    ///
    /// Reserved is what a start holds of your balance for a time limit of
    /// 12 hours. A shorter one can reserve less.
    Tiers {
        #[command(flatten)]
        filter: LeaseFilterArgs,
    },
    /// List leases for your account key or selected Build key.
    List {
        /// Maximum leases to return.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=200))]
        limit: Option<u16>,
        /// Cursor from the last page.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Read a lease and its usage.
    Get {
        /// Builder lease ID.
        id: Uuid,
        /// Wait up to this many seconds for SSH to be ready.
        #[arg(long, value_name = "SECONDS", value_parser = duration_parser())]
        wait: Option<u64>,
    },
    /// End access and settle a lease.
    Delete {
        /// Builder lease ID.
        id: Uuid,
    },
    /// Open an SSH session as root on a ready builder.
    Connect {
        /// Builder lease ID.
        id: Uuid,
        /// SSH private key file. You can also use your SSH agent.
        #[arg(short = 'i', long, value_name = "FILE")]
        identity: Option<PathBuf>,
        /// Remote command for OpenSSH to run.
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Kind {
    Native,
    Vm,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Tier {
    #[value(name = "2k")]
    K2,
    #[value(name = "4k")]
    K4,
    #[value(name = "8k")]
    K8,
    #[value(name = "12k")]
    K12,
    #[value(name = "16k")]
    K16,
    #[value(name = "24k")]
    K24,
    #[value(name = "32k")]
    K32,
}

impl Tier {
    /// The tier as requests spell it: `4k`.
    pub(crate) fn key(self) -> String {
        self.to_possible_value()
            .expect("builder tier")
            .get_name()
            .to_owned()
    }
}

/// What a new lease asks for, apart from how long it runs.
#[derive(Args)]
pub(crate) struct LeaseArgs {
    /// Builder size.
    #[arg(long, value_enum)]
    tier: Tier,
    /// Native Linux container or Debian 13 VM.
    #[arg(long, value_enum)]
    kind: Kind,
    /// Native image slug. Defaults to ghostrack-renter-builder for a VM.
    #[arg(long, value_parser = parse_image)]
    image: Option<String>,
    /// Exact image SHA-256 digest.
    #[arg(long, value_parser = parse_digest, value_name = "SHA256")]
    sha256: Option<String>,
    /// OpenSSH public key file for root access.
    #[arg(long, alias = "ssh-public-key", value_name = "FILE")]
    ssh_key_file: PathBuf,
    #[command(flatten)]
    filter: LeaseFilterArgs,
}

#[derive(Args)]
pub(crate) struct StartArgs {
    #[command(flatten)]
    lease: LeaseArgs,
    /// Wall-clock time from admission, including provisioning: 90s, 15m, 2h,
    /// or minutes without a unit (at most 12h).
    #[arg(
        long,
        value_name = "TIME",
        value_parser = parse_time_limit,
        required_unless_present = "duration",
        conflicts_with = "duration"
    )]
    max_time: Option<u32>,
    /// The time limit in seconds, as ghost took it before `--max-time`.
    #[arg(
        long,
        alias = "duration-seconds",
        hide = true,
        value_name = "SECONDS",
        value_parser = duration_parser()
    )]
    duration: Option<u64>,
    /// Key for retrying this exact request. Generated when omitted.
    #[arg(long, value_parser = crate::parse_idempotency_key)]
    idempotency_key: Option<String>,
}

fn duration_parser() -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(1..=MAX_DURATION_SECONDS)
}

fn parse_image(image: &str) -> Result<String, String> {
    if ghostrack_client_api::website::is_stock_image_slug(image) {
        Ok(image.to_owned())
    } else {
        Err("use an image slug of lowercase letters, digits, dots and hyphens".to_owned())
    }
}

fn parse_digest(digest: &str) -> Result<String, String> {
    let digest = digest.strip_prefix("sha256:").unwrap_or(digest);
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(digest.to_owned())
    } else {
        Err("use a SHA-256 digest of 64 lowercase hexadecimal digits".to_owned())
    }
}

struct BuilderApi {
    base: Url,
    client: reqwest::Client,
    credential: BuilderCredential,
}

enum BuilderCredential {
    BuildKey(HeaderValue),
    Owner(Box<AuthenticationIdentity>),
}

impl BuilderCredential {
    fn load(seed_file: Option<&Path>) -> Result<Self> {
        let secret = match std::env::var(BUILD_KEY_ENV) {
            Ok(secret) => Zeroizing::new(secret),
            Err(std::env::VarError::NotPresent) => {
                let identity = crate::account_identity(seed_file)?.context(
                    "no account key found; restore your key or generate one with `ghost key generate`",
                )?;
                return Ok(Self::Owner(Box::new(identity)));
            }
            Err(std::env::VarError::NotUnicode(_)) => bail!("GHOST_BUILD_KEY must be valid UTF-8"),
        };
        ensure!(
            secret.strip_prefix("ghb_").is_some_and(|encoded| {
                encoded.len() == 43
                    && encoded
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            }),
            "GHOST_BUILD_KEY must contain a Build key beginning with ghb_"
        );
        let bearer = Zeroizing::new(format!("Bearer {}", *secret));
        let mut authorization = HeaderValue::from_str(&bearer)
            .map_err(|_| anyhow::anyhow!("GHOST_BUILD_KEY cannot be used as an HTTP credential"))?;
        authorization.set_sensitive(true);
        Ok(Self::BuildKey(authorization))
    }
}

#[derive(Default, Deserialize)]
struct ErrorFields {
    code: Option<String>,
    request_id: Option<String>,
    /// The numbers of a refusal for money.
    reservation_microusd: Option<u64>,
    missing_microusd: Option<u64>,
    protected_microusd: Option<u64>,
}

/// What a refused start asked for, as its refusal names it.
#[derive(Clone, Copy)]
struct Asked {
    tier: Tier,
    /// Whether it named providers or locations.
    filtered: bool,
}

impl Asked {
    fn of(args: &LeaseArgs) -> Self {
        Self {
            tier: args.tier,
            filtered: !(args.filter.providers.is_empty() && args.filter.locations.is_empty()),
        }
    }

    /// What the start reserves and what is missing, when the refusal says.
    fn funds(self, fields: &ErrorFields) -> Option<String> {
        let (reservation, missing) = (fields.reservation_microusd?, fields.missing_microusd?);
        let protected = fields
            .protected_microusd
            .filter(|&protected| protected > 0)
            .map(|protected| format!(", {} of which is protected", cents(protected)))
            .unwrap_or_default();
        Some(format!(
            "A {} builder reserves {}. Add {} to your balance{protected}",
            self.tier.key(),
            cents(reservation),
            cents(missing)
        ))
    }
}

/// Micro-dollars in whole cents, rounded up: a deposit of it is enough.
fn cents(microusd: u64) -> String {
    let cents = microusd.div_ceil(10_000);
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// The rows and the note `ghost builder tiers` shows for reading.
pub(crate) fn tier_rows(tiers: &Value) -> Option<(Vec<Value>, Option<String>)> {
    let rows = tiers["items"]
        .as_array()?
        .iter()
        .map(|tier| {
            json!({
                "tier": tier["tier"],
                "up_to_per_hour": tier["ceiling_microusd_per_hour"].as_u64().map(dollars),
                "reserved": tier["reservation_microusd"]
                    .as_u64()
                    .map_or_else(|| "none now".to_owned(), cents),
            })
        })
        .collect();
    let creation = tiers["creation_charge_microusd"].as_u64();
    let note = creation.map(|charge| format!("Creation: {} once", dollars(charge)));
    Some((rows, note))
}

impl ErrorFields {
    async fn read(response: &mut Response) -> Option<Self> {
        let json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
        if !json
            || response
                .content_length()
                .is_some_and(|length| length > MAX_ERROR_BODY as u64)
        {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > MAX_ERROR_BODY - body.len() {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).ok()
    }
}

impl BuilderApi {
    fn new(api_url: &str, seed_file: Option<&Path>) -> Result<Self> {
        let base = parse_base_url(api_url)?;
        ensure!(
            base.scheme() == "https"
                || base.host_str().is_some_and(|host| {
                    host.trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
                }),
            "builder credentials require HTTPS except on a loopback test backend"
        );
        let credential = BuilderCredential::load(seed_file)?;
        let client = http_client_builder(crate::release())?
            .no_proxy()
            .http1_only()
            .build()
            .context("build builder API client")?;
        Ok(Self {
            base,
            client,
            credential,
        })
    }

    fn request(&self, method: &Method, path: &str) -> Result<reqwest::RequestBuilder> {
        Ok(self.encoded_request(method, &self.base.join(path)?, None, None))
    }

    fn encoded_request(
        &self,
        method: &Method,
        url: &Url,
        body: Option<Vec<u8>>,
        idempotency_key: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let request = self.client.request(method.clone(), url.clone());
        let mut request = match &self.credential {
            BuilderCredential::BuildKey(authorization) => {
                request.header(AUTHORIZATION, authorization.clone())
            }
            BuilderCredential::Owner(identity) => sign_request(
                request,
                identity,
                method,
                url,
                body.as_deref().unwrap_or_default(),
                idempotency_key,
            ),
        };
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }
        request
    }

    fn contains_build_key(&self, text: &str) -> bool {
        let BuilderCredential::BuildKey(authorization) = &self.credential else {
            return false;
        };
        let bearer = authorization.to_str().expect("ASCII Build key");
        text.contains(&bearer["Bearer ".len()..])
    }

    fn safe_error_code(&self, code: &str) -> bool {
        (1..=64).contains(&code.len())
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            && !self.contains_build_key(code)
    }

    async fn refusal(
        &self,
        mut response: Response,
        ssh_lease: Option<Uuid>,
        asked: Option<Asked>,
    ) -> anyhow::Error {
        let status = response.status();
        let fields = ErrorFields::read(&mut response).await.unwrap_or_default();
        let request_id = fields
            .request_id
            .as_deref()
            .and_then(|value| Uuid::try_parse(value).ok())
            .or_else(|| {
                let value = response.headers().get("x-request-id")?.to_str().ok()?;
                Uuid::try_parse(value).ok()
            });
        let funds = asked.and_then(|asked| asked.funds(&fields));
        let code = fields.code.filter(|code| self.safe_error_code(code));
        let message = match (status, ssh_lease) {
            (StatusCode::CONFLICT, Some(id)) if code.as_deref() == Some("builder_ssh_legacy") => {
                format!(
                    "builder {id} predates direct SSH. Use the previous ghost CLI until the lease ends"
                )
            }
            (StatusCode::NOT_FOUND, Some(id)) => {
                format!("builder {id} is unavailable for SSH")
            }
            (StatusCode::UNAUTHORIZED, _) => {
                let credential = match self.credential {
                    BuilderCredential::BuildKey(_) => "GHOST_BUILD_KEY",
                    BuilderCredential::Owner(_) => "the account key",
                };
                format!("builder API rejected {credential} ({status})")
            }
            (StatusCode::BAD_REQUEST, _) if code.as_deref() == Some("no_matching_offering") => {
                let places = if asked.is_some_and(|asked| !asked.filtered) {
                    ""
                } else {
                    " from these providers and locations"
                };
                format!("no builder is available{places} now ({status})")
            }
            (StatusCode::FORBIDDEN, _) if code.as_deref() == Some("trial_limit") => {
                format!(
                    "too many builders at once for a trial; a deposit lifts the trial's limits ({status})"
                )
            }
            (StatusCode::PAYMENT_REQUIRED, _) => match funds {
                Some(funds) => format!("{funds} ({status})"),
                None => {
                    format!("insufficient available balance for the builder reservation ({status})")
                }
            },
            (StatusCode::CONFLICT, _) => {
                format!("{} ({status})", conflict_message(code.as_deref()))
            }
            _ => format!("builder API returned {status}"),
        };
        status_error(
            status,
            code,
            None,
            request_id.map(|id| id.to_string()),
            message,
        )
    }

    async fn receive(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        self.receive_asked(request, None).await
    }

    async fn receive_asked(
        &self,
        request: reqwest::RequestBuilder,
        asked: Option<Asked>,
    ) -> Result<Value> {
        let response = request
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("send builder API request")?;
        if !response.status().is_success() {
            return Err(self.refusal(response, None, asked).await);
        }
        if response
            .headers()
            .get("x-ghost-builder-ssh-transport")
            .is_some_and(|value| value == "legacy")
        {
            bail!("This lease predates direct SSH. Use the previous ghost CLI until it ends");
        }
        let body = response
            .bytes()
            .await
            .map_err(reqwest::Error::without_url)
            .context("read builder API result")?;
        serde_json::from_slice(&body).context("decode builder API result")
    }

    /// Ask once for a lease of `body` under `key`.
    async fn start(&self, body: Vec<u8>, key: &str, asked: Asked) -> Result<Value> {
        let url = self.base.join(DIRECT_LEASES)?;
        let request = self.encoded_request(&Method::POST, &url, Some(body), Some(key));
        self.receive_asked(request, Some(asked)).await
    }

    async fn delete(&self, id: Uuid) -> Result<Value> {
        self.receive(self.request(&Method::DELETE, &format!("{MUTATE_LEASES}/{id}"))?)
            .await
    }

    async fn get(&self, id: Uuid) -> Result<Value> {
        self.receive(self.request(&Method::GET, &format!("{LEASES}/{id}"))?)
            .await
    }

    /// Wait up to `seconds` for lease `id` to be ready. For `new_for` from
    /// the call, a 404 is a replica that does not know the new lease yet.
    async fn wait(&self, id: Uuid, seconds: u64, new_for: Duration) -> Result<Value> {
        let called = Instant::now();
        timeout(Duration::from_secs(seconds), async {
            loop {
                let lease = match self.get(id).await {
                    Ok(lease) => lease,
                    Err(error)
                        if is_transient(&error)
                            || (called.elapsed() < new_for
                                && rejection(&error)
                                    .is_some_and(|answer| answer.status == 404)) =>
                    {
                        sleep(READINESS_POLL_INTERVAL).await;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                match lease["state"].as_str() {
                    Some("ready") => return Ok(lease),
                    Some("queued" | "provisioning") => sleep(READINESS_POLL_INTERVAL).await,
                    Some("ending" | "finished") => {
                        if let Some(code) = lease["provisioning_error"]
                            .as_str()
                            .filter(|code| self.safe_error_code(code))
                        {
                            bail!("builder {id} ended before it was ready ({code})");
                        }
                        bail!("builder {id} ended before it was ready");
                    }
                    _ => bail!("builder {id} reported an unknown state"),
                }
            }
        })
        .await
        .with_context(|| format!("builder {id} did not become ready within {seconds} seconds"))?
    }

    async fn ssh_endpoint(&self, id: Uuid) -> Result<SshEndpoint> {
        let response = self
            .request(&Method::GET, &format!("{LEASES}/{id}/ssh-endpoint"))?
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("look up the builder SSH endpoint")?;
        if !response.status().is_success() {
            return Err(self.refusal(response, Some(id), None).await);
        }
        response
            .json()
            .await
            .map_err(reqwest::Error::without_url)
            .context("decode the builder SSH endpoint")
    }
}

/// What a builder request's 409 says, by its code.
fn conflict_message(code: Option<&str>) -> &'static str {
    match code {
        Some("idempotency_key_reused") => {
            "the idempotency key was already used for a different request"
        }
        Some("renter_builder_lease_conflict") => {
            "too many builders are open on this account; stop one or wait for one to end"
        }
        Some("renter_builder_daily_limit") => {
            "this account has started its maximum number of builders for 24 hours"
        }
        Some("admission_lost") => "this builder's reservation has ended; start another one",
        _ => "the builder request conflicts with its current state",
    }
}

#[derive(Deserialize)]
struct SshEndpoint {
    host: Ipv4Addr,
    port: std::num::NonZeroU16,
    host_key: String,
}

pub(crate) async fn execute(cli: &Cli, command: &BuilderCommand) -> Result<Value> {
    let api = BuilderApi::new(&cli.globals.api_url, cli.globals.seed_file.as_deref())?;
    match command {
        BuilderCommand::Start(args) => {
            let seconds = args
                .duration
                .or(args.max_time.map(u64::from))
                .context("name the time limit with --max-time")?;
            let (body, _) = lease_body(cli, &args.lease, seconds).await?;
            let idempotency_key = args
                .idempotency_key
                .clone()
                .unwrap_or_else(crate::fresh_idempotency_key);
            ensure!(
                !api.contains_build_key(&idempotency_key),
                "use an idempotency key separate from GHOST_BUILD_KEY"
            );
            let mut lease = api
                .start(body, &idempotency_key, Asked::of(&args.lease))
                .await
                .map_err(|error| args.lease.filter.explain(error))
                .with_context(|| {
                    format!(
                        "retry this request with --idempotency-key={}",
                        crate::shell_word(&idempotency_key)
                    )
                })?;
            lease
                .as_object_mut()
                .context("builder API result must be an object")?
                .insert("idempotency_key".to_owned(), json!(idempotency_key));
            Ok(lease)
        }
        BuilderCommand::Tiers { filter } => {
            let mut lists = json!({});
            filter
                .add_to(&cli.globals.api_client()?, false, &mut lists)
                .await?;
            let mut url = api.base.join(TIERS)?;
            for name in ["providers", "locations"] {
                if let Some(entries) = lists[name].as_array() {
                    let entries: Vec<_> = entries.iter().filter_map(Value::as_str).collect();
                    url.query_pairs_mut().append_pair(name, &entries.join(","));
                }
            }
            api.receive(api.encoded_request(&Method::GET, &url, None, None))
                .await
        }
        BuilderCommand::List { limit, cursor } => {
            let mut url = api.base.join(LEASES)?;
            if limit.is_some() || cursor.is_some() {
                let mut query = url.query_pairs_mut();
                if let Some(limit) = limit {
                    query.append_pair("limit", &limit.to_string());
                }
                if let Some(cursor) = cursor {
                    query.append_pair("cursor", cursor);
                }
            }
            api.receive(api.encoded_request(&Method::GET, &url, None, None))
                .await
        }
        BuilderCommand::Get {
            id,
            wait: Some(seconds),
        } => api.wait(*id, *seconds, Duration::ZERO).await,
        BuilderCommand::Get { id, wait: None } => api.get(*id).await,
        BuilderCommand::Delete { id } => api.delete(*id).await,
        BuilderCommand::Connect { .. } | BuilderCommand::Run(_) => {
            bail!("builder connect and run need the SSH terminal")
        }
    }
}

/// The request that asks for `args`' lease of `seconds`, and the providers it
/// names. An alias is found in the public catalog: a Build key signs no
/// account request.
async fn lease_body(cli: &Cli, args: &LeaseArgs, seconds: u64) -> Result<(Vec<u8>, Vec<Uuid>)> {
    let image = match (args.kind, args.image.as_deref()) {
        (Kind::Vm, None | Some(VM_IMAGE)) => VM_IMAGE,
        (Kind::Vm, Some(_)) => bail!("VM builders use the {VM_IMAGE} image"),
        (Kind::Native, Some(image)) => image,
        (Kind::Native, None) => bail!("native builders require --image"),
    };
    let keys = crate::load_ssh_keys(&[], std::slice::from_ref(&args.ssh_key_file))?;
    let [key] = keys.as_slice() else {
        bail!("--ssh-key-file must contain one OpenSSH public key");
    };
    let mut body = json!({
        "tier": args.tier.key(),
        "kind": args.kind.to_possible_value().expect("builder kind").get_name(),
        "image": image,
        "sha256": args.sha256,
        "ssh_public_key": key,
        "duration_seconds": seconds,
    });
    let providers = args
        .filter
        .add_to(&cli.globals.api_client()?, false, &mut body)
        .await?;
    Ok((
        serde_json::to_vec(&body).context("encode builder request")?,
        providers,
    ))
}

pub(crate) fn host_alias(id: Uuid) -> String {
    format!("ghost-builder-{id}")
}

/// How ssh takes its terminal.
#[derive(Clone, Copy)]
pub(crate) enum Tty {
    /// As ssh decides.
    Default,
    /// None, and no question asked: a program drives it.
    Batch,
    /// A terminal on the builder.
    Remote,
}

/// The absolute path of the SSH identity file `-i` names, which is a file
/// that can be read.
fn checked_identity(identity: Option<&Path>) -> Result<Option<PathBuf>> {
    let identity = identity
        .map(std::path::absolute)
        .transpose()
        .context("locate SSH identity file (-i)")?;
    if let Some(identity) = &identity {
        let metadata = std::fs::metadata(identity).context("read SSH identity file (-i)")?;
        ensure!(
            metadata.is_file(),
            "SSH identity (-i) must be a regular file"
        );
        std::fs::File::open(identity).context("open SSH identity file (-i)")?;
    }
    Ok(identity)
}

pub(crate) async fn ssh_command(
    api_url: &str,
    seed_file: Option<&Path>,
    id: Uuid,
    identity: Option<&Path>,
    tty: Tty,
) -> Result<(Process, NamedTempFile)> {
    let identity = checked_identity(identity)?;
    let endpoint = BuilderApi::new(api_url, seed_file)?
        .ssh_endpoint(id)
        .await?;
    pinned_ssh(id, &endpoint, identity, tty)
}

/// The ssh to `endpoint`, lease `id`'s, with its host key pinned in the file
/// returned with it.
fn pinned_ssh(
    id: Uuid,
    endpoint: &SshEndpoint,
    identity: Option<PathBuf>,
    tty: Tty,
) -> Result<(Process, NamedTempFile)> {
    ensure!(
        crate::valid_ssh_public_key(&endpoint.host_key),
        "the builder API returned an invalid SSH host key"
    );
    let alias = host_alias(id);
    let mut key = endpoint.host_key.split_ascii_whitespace();
    let algorithm = key.next().expect("validated SSH key type");
    let blob = key.next().expect("validated SSH key blob");
    let mut known_hosts =
        NamedTempFile::new().context("create the builder SSH known-hosts file")?;
    writeln!(known_hosts, "{alias} {algorithm} {blob}")
        .context("write the builder SSH host key")?;
    let mut ssh = Process::new("ssh");
    ssh.args(["-F", "none"])
        .args(["-o", "StrictHostKeyChecking=yes"])
        .args(["-o", "GlobalKnownHostsFile=none"])
        .args(["-o", "CheckHostIP=no"])
        .args(["-o", "UpdateHostKeys=no"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "PreferredAuthentications=publickey"])
        .args(["-o", "ConnectTimeout=15"])
        .args(["-o", "ConnectionAttempts=10"])
        .args(["-o", "ServerAliveInterval=15"])
        .args(["-o", "ServerAliveCountMax=3"])
        .arg("-o")
        .arg(format!("HostKeyAlias={alias}"))
        .args(["-o", "UserKnownHostsFile=${GHOST_BUILDER_KNOWN_HOSTS_FILE}"])
        .env("GHOST_BUILDER_KNOWN_HOSTS_FILE", known_hosts.path())
        .env_remove(BUILD_KEY_ENV)
        .env_remove("GHOST_SEED_FILE")
        .env_remove("GHOST_RECOVERY_SEED_FILE")
        .kill_on_drop(true);
    match tty {
        Tty::Default => {}
        Tty::Batch => {
            ssh.args(["-T", "-o", "BatchMode=yes"]);
        }
        Tty::Remote => {
            ssh.arg("-t");
        }
    }
    if let Some(identity) = identity {
        ssh.args(["-o", "IdentitiesOnly=yes"])
            .arg("-i")
            .arg(identity);
    }
    ssh.arg("-p")
        .arg(endpoint.port.to_string())
        .args(["-l", "root", "--"])
        .arg(endpoint.host.to_string());
    Ok((ssh, known_hosts))
}

/// Run `ghost builder connect`, leaving OpenSSH's terminal and exit status
/// intact. Returns `None` for all other commands.
pub async fn run_builder_connect(cli: &Cli) -> Option<u8> {
    let Command::Builder {
        command:
            BuilderCommand::Connect {
                id,
                identity,
                command,
            },
    } = &cli.command
    else {
        return None;
    };
    let result: Result<u8> = async {
        let (mut ssh, _known_hosts) = ssh_command(
            &cli.globals.api_url,
            cli.globals.seed_file.as_deref(),
            *id,
            identity.as_deref(),
            Tty::Default,
        )
        .await?;
        let status = ssh
            .args(command)
            .status()
            .await
            .context("run OpenSSH for the builder")?;
        Ok(status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(255))
    }
    .await;
    Some(match result {
        Ok(code) => code,
        Err(error) => {
            crate::notice(&crate::render_error(&error, Terminal::stderr()));
            255
        }
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[test]
    fn a_refusal_for_money_names_its_numbers() {
        let said = |body: Value| {
            let asked = Asked {
                tier: Tier::K24,
                filtered: false,
            };
            asked.funds(&serde_json::from_value(body).unwrap())
        };
        assert_eq!(
            said(json!({
                "reservation_microusd": 17_600_000, "missing_microusd": 3_240_001,
                "protected_microusd": 5_000_000,
            }))
            .unwrap(),
            "A 24k builder reserves $17.60. Add $3.25 to your balance, $5.00 of which is protected"
        );
        assert_eq!(
            said(json!({
                "reservation_microusd": 17_600_000, "missing_microusd": 3_250_000,
                "protected_microusd": 0,
            }))
            .unwrap(),
            "A 24k builder reserves $17.60. Add $3.25 to your balance"
        );
        assert_eq!(said(json!({"code": "insufficient_balance"})), None);
    }

    #[test]
    fn the_tiers_are_a_table() {
        let tiers = json!({
            "creation_charge_microusd": 10_000,
            "items": [
                {"tier": "2k", "ceiling_microusd_per_hour": 30_000, "reservation_microusd": 2_760_000},
                {"tier": "32k", "ceiling_microusd_per_hour": 600_000, "reservation_microusd": null},
            ],
        });
        let cli = Cli::try_parse_from(["ghost", "builder", "tiers", "--location", "DE"]).unwrap();
        assert_eq!(
            crate::render_result(&cli, &tiers, Terminal::plain()),
            "  TIER  UP_TO_PER_HOUR  RESERVED
  2k    $0.03           $2.76
  32k   $0.60           none now

  Creation: $0.01 once"
        );
    }

    #[test]
    fn a_builder_image_slug_takes_dots() {
        for slug in ["ubuntu-22.04", "debian-13", "ghostrack-renter-builder"] {
            assert_eq!(parse_image(slug).as_deref(), Ok(slug));
        }
        for refused in ["", "Ubuntu-22.04", "ubuntu:22.04", "a/b"] {
            assert!(parse_image(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_start_takes_max_time_or_the_older_duration_in_seconds() {
        let seconds = |limit: &[&str]| {
            let mut args = vec![
                "ghost",
                "builder",
                "start",
                "--tier",
                "2k",
                "--kind",
                "vm",
                "--ssh-key-file",
                "k",
            ];
            args.extend_from_slice(limit);
            let cli = Cli::try_parse_from(args).ok()?;
            let Command::Builder {
                command: BuilderCommand::Start(args),
            } = cli.command
            else {
                return None;
            };
            args.duration.or(args.max_time.map(u64::from))
        };
        assert_eq!(seconds(&["--max-time", "15m"]), Some(900));
        assert_eq!(seconds(&["--max-time", "90"]), Some(5_400));
        assert_eq!(seconds(&["--duration", "900"]), Some(900));
        assert_eq!(seconds(&["--duration-seconds", "900"]), Some(900));
        assert_eq!(seconds(&[]), None);
        assert_eq!(seconds(&["--max-time", "1m", "--duration", "60"]), None);
    }
}
