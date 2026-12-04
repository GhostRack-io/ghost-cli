//! Temporary builders use the saved account key or an explicit Build key for
//! the lease API and private SSH relay. OpenSSH authenticates the guest session.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Subcommand, ValueEnum};
use futures_util::{SinkExt as _, StreamExt as _};
use reqwest::{
    Method, Response, StatusCode, Upgraded, Url,
    header::{
        AUTHORIZATION, CONNECTION, CONTENT_TYPE, HeaderMap, HeaderValue, SEC_WEBSOCKET_ACCEPT,
        SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION,
        UPGRADE,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    process::Command as Process,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error as WebSocketError,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Message, Role, WebSocketConfig},
    },
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Cli, Command, Terminal,
    api::{http_client_builder, is_transient, parse_base_url, sign_request, status_error},
    keys::AuthenticationIdentity,
};

pub(crate) const BUILD_KEY_ENV: &str = "GHOST_BUILD_KEY";
const LEASES: &str = "v1/builders/leases";
const MUTATE_LEASES: &str = "api/mut/v1/builders/leases";
const VM_IMAGE: &str = "ghostrack-renter-builder";
const MAX_DURATION_SECONDS: u64 = 43_200;
const MAX_ERROR_BODY: usize = 8 * 1024;
const CHUNK: usize = 16 * 1024;
const READINESS_POLL_INTERVAL: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Subcommand)]
pub(crate) enum BuilderCommand {
    /// Reserve balance and start a fresh builder.
    Start(StartArgs),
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
enum Tier {
    #[value(name = "2k")]
    K2,
    #[value(name = "4k")]
    K4,
    #[value(name = "8k")]
    K8,
    #[value(name = "16k")]
    K16,
    #[value(name = "32k")]
    K32,
}

#[derive(Args)]
pub(crate) struct StartArgs {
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
    /// Wall-clock time from admission, including provisioning.
    #[arg(long, alias = "duration-seconds", value_name = "SECONDS", value_parser = duration_parser())]
    duration: u64,
    /// OpenSSH public key file for root access.
    #[arg(long, alias = "ssh-public-key", value_name = "FILE")]
    ssh_key_file: PathBuf,
    /// Key for retrying this exact request. Generated when omitted.
    #[arg(long, value_parser = crate::parse_idempotency_key)]
    idempotency_key: Option<String>,
}

fn duration_parser() -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(1..=MAX_DURATION_SECONDS)
}

fn parse_image(image: &str) -> Result<String, String> {
    if (1..=80).contains(&image.len())
        && image
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        Ok(image.to_owned())
    } else {
        Err("use an image slug of lowercase letters, digits and hyphens".to_owned())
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

    async fn refusal(&self, mut response: Response, ssh_lease: Option<Uuid>) -> anyhow::Error {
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
        let code = fields.code.filter(|code| self.safe_error_code(code));
        let message = match (status, ssh_lease) {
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
            (StatusCode::PAYMENT_REQUIRED, _) => {
                format!("insufficient available balance for the builder reservation ({status})")
            }
            (StatusCode::CONFLICT, _) => format!(
                "the idempotency key was reused for a different request or a lease limit was reached ({status})"
            ),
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
        let response = request
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("send builder API request")?;
        if !response.status().is_success() {
            return Err(self.refusal(response, None).await);
        }
        let body = response
            .bytes()
            .await
            .map_err(reqwest::Error::without_url)
            .context("read builder API result")?;
        serde_json::from_slice(&body).context("decode builder API result")
    }

    async fn get(&self, id: Uuid) -> Result<Value> {
        self.receive(self.request(&Method::GET, &format!("{LEASES}/{id}"))?)
            .await
    }

    async fn wait(&self, id: Uuid, seconds: u64) -> Result<Value> {
        timeout(Duration::from_secs(seconds), async {
            loop {
                let lease = match self.get(id).await {
                    Ok(lease) => lease,
                    Err(error) if is_transient(&error) => {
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

    async fn open_ssh(&self, id: Uuid) -> Result<WebSocketStream<Upgraded>> {
        // Reuse the API client's TLS validation, timeouts and no-redirect
        // policy. A WebSocket starts as an HTTP/1.1 upgrade on the same URL.
        let key = generate_key();
        let response = self
            .request(&Method::GET, &format!("{LEASES}/{id}/ssh"))?
            .version(reqwest::Version::HTTP_11)
            .header(UPGRADE, "websocket")
            .header(CONNECTION, "Upgrade")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .header(SEC_WEBSOCKET_KEY, &key)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("open builder SSH relay")?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(self.refusal(response, Some(id)).await);
        }
        let headers = response.headers();
        let accept = derive_accept_key(key.as_bytes());
        ensure!(
            has_header_token(headers, UPGRADE, "websocket")
                && has_header_token(headers, CONNECTION, "upgrade")
                && headers
                    .get(SEC_WEBSOCKET_ACCEPT)
                    .is_some_and(|value| value.as_bytes() == accept.as_bytes())
                && !headers.contains_key(SEC_WEBSOCKET_EXTENSIONS)
                && !headers.contains_key(SEC_WEBSOCKET_PROTOCOL),
            "invalid WebSocket handshake from the builder API"
        );
        let io = timeout(IO_TIMEOUT, response.upgrade())
            .await
            .context("builder SSH upgrade timed out")?
            .context("upgrade the builder SSH relay")?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(CHUNK))
            .max_frame_size(Some(CHUNK))
            .write_buffer_size(CHUNK)
            .max_write_buffer_size(CHUNK * 4);
        Ok(WebSocketStream::from_raw_socket(io, Role::Client, Some(config)).await)
    }
}

fn has_header_token(headers: &HeaderMap, name: reqwest::header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| token.eq_ignore_ascii_case(value.trim()))
}

pub(crate) async fn execute(cli: &Cli, command: &BuilderCommand) -> Result<Value> {
    let api = BuilderApi::new(&cli.globals.api_url, cli.globals.seed_file.as_deref())?;
    match command {
        BuilderCommand::Start(args) => {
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
            let body = json!({
                "tier": args.tier.to_possible_value().expect("builder tier").get_name(),
                "kind": args.kind.to_possible_value().expect("builder kind").get_name(),
                "image": image,
                "sha256": args.sha256,
                "ssh_public_key": key,
                "duration_seconds": args.duration,
            });
            let idempotency_key = args
                .idempotency_key
                .clone()
                .unwrap_or_else(crate::fresh_idempotency_key);
            ensure!(
                !api.contains_build_key(&idempotency_key),
                "use an idempotency key separate from GHOST_BUILD_KEY"
            );
            let mut lease = api
                .receive(api.encoded_request(
                    &Method::POST,
                    &api.base.join(MUTATE_LEASES)?,
                    Some(serde_json::to_vec(&body).context("encode builder request")?),
                    Some(&idempotency_key),
                ))
                .await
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
        } => api.wait(*id, *seconds).await,
        BuilderCommand::Get { id, wait: None } => api.get(*id).await,
        BuilderCommand::Delete { id } => {
            api.receive(api.request(&Method::DELETE, &format!("{MUTATE_LEASES}/{id}"))?)
                .await
        }
        BuilderCommand::Connect { .. } => bail!("builder connect requires the SSH terminal"),
    }
}

pub(crate) fn host_alias(id: Uuid) -> String {
    format!("ghost-builder-{id}")
}

/// Own one authenticated stream until its SSH process or caller is done.
pub(crate) struct Relay(JoinHandle<Result<()>>);

impl Drop for Relay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn ssh_command(
    api_url: &str,
    seed_file: Option<&Path>,
    id: Uuid,
    identity: Option<&Path>,
    batch: bool,
) -> Result<(Process, Relay)> {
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
    #[cfg(unix)]
    let known_hosts = crate::ghostd::known_hosts_file()?;
    let socket = BuilderApi::new(api_url, seed_file)?.open_ssh(id).await?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .context("listen for the local OpenSSH connection")?;
    let port = listener.local_addr()?.port();
    let mut ssh = Process::new("ssh");
    ssh.args(["-F", "none"])
        .args(["-o", "StrictHostKeyChecking=accept-new"])
        .args(["-o", "GlobalKnownHostsFile=none"])
        .args(["-o", "HashKnownHosts=no"])
        .args(["-o", "CheckHostIP=no"])
        .args(["-o", "UpdateHostKeys=no"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "ConnectTimeout=30"])
        .args(["-o", "ServerAliveInterval=15"])
        .args(["-o", "ServerAliveCountMax=3"])
        .arg("-o")
        .arg(format!("HostKeyAlias={}", host_alias(id)))
        .env_remove(BUILD_KEY_ENV)
        .kill_on_drop(true);
    #[cfg(unix)]
    ssh.args(["-o", "UserKnownHostsFile=${GHOST_BUILDER_KNOWN_HOSTS_FILE}"])
        .env("GHOST_BUILDER_KNOWN_HOSTS_FILE", known_hosts);
    if batch {
        ssh.args(["-T", "-o", "BatchMode=yes"]);
    }
    if let Some(identity) = identity {
        ssh.args(["-o", "IdentitiesOnly=yes"])
            .arg("-i")
            .arg(identity);
    }
    ssh.arg("-p")
        .arg(port.to_string())
        .args(["-l", "root", "--", "127.0.0.1"]);
    let relay = Relay(tokio::spawn(async move {
        let (stream, _) = timeout(IO_TIMEOUT, listener.accept())
            .await
            .context("OpenSSH did not connect to its local relay")?
            .context("accept the local OpenSSH connection")?;
        drop(listener);
        timeout(
            Duration::from_secs(MAX_DURATION_SECONDS),
            forward(socket, stream),
        )
        .await
        .context("builder SSH relay reached its maximum lifetime")?
    }));
    Ok((ssh, relay))
}

async fn forward(socket: WebSocketStream<Upgraded>, ssh: TcpStream) -> Result<()> {
    let (mut remote_out, mut remote_in) = socket.split();
    let (mut local_in, mut local_out) = ssh.into_split();
    let from_server = async {
        while let Some(message) = remote_in.next().await {
            match message {
                Ok(Message::Binary(bytes)) => {
                    timeout(IO_TIMEOUT, local_out.write_all(&bytes)).await??;
                }
                // Tungstenite queues the Pong and flushes it on the next read.
                Ok(Message::Ping(_) | Message::Pong(_)) => {}
                Ok(Message::Close(_))
                | Err(WebSocketError::ConnectionClosed
                    | WebSocketError::Protocol(tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake)) => break,
                Ok(_) => bail!("builder SSH relay sent a non-binary data message"),
                Err(error) => return Err(error).context("read from the builder SSH relay"),
            }
        }
        local_out.shutdown().await?;
        Ok(())
    };
    let from_ssh = async {
        let mut buffer = vec![0; CHUNK];
        loop {
            let size = local_in.read(&mut buffer).await?;
            if size == 0 {
                return Ok(());
            }
            timeout(
                IO_TIMEOUT,
                remote_out.send(Message::Binary(buffer[..size].to_vec().into())),
            )
            .await??;
        }
    };
    let result = tokio::select! {
        biased;
        result = from_server => result,
        result = from_ssh => result,
    };
    // On a remote Close, tungstenite has queued its close reply. With
    // local EOF, closing the WebSocket releases the primary's stream.
    let _ = timeout(CLOSE_TIMEOUT, remote_out.close()).await;
    result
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
        let (mut ssh, mut relay) = ssh_command(
            &cli.globals.api_url,
            cli.globals.seed_file.as_deref(),
            *id,
            identity.as_deref(),
            false,
        )
        .await?;
        let mut child = ssh
            .args(command)
            .spawn()
            .context("run OpenSSH for the builder")?;
        let status = tokio::select! {
            biased;
            status = child.wait() => status?,
            result = &mut relay.0 => {
                result??;
                timeout(CLOSE_TIMEOUT, child.wait())
                    .await
                    .context("OpenSSH did not exit after its relay closed")??
            }
        };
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
