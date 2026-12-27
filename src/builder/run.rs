//! `ghost builder run` (item 402): a lease for one command, deleted on every
//! way out once there is a lease ID.

use std::{ffi::OsString, io::IsTerminal as _, path::PathBuf, time::Duration};

use anyhow::{Context as _, Result, ensure};
use clap::Args;
use serde_json::Value;
use tokio::{
    process::Child,
    time::{Instant, sleep},
};
use uuid::Uuid;

use super::{
    Asked, BuilderApi, BuilderCommand, LeaseArgs, READINESS_POLL_INTERVAL, SshEndpoint, Tty,
    checked_identity, lease_body, pinned_ssh,
};
use crate::{
    Cli, Command, Terminal,
    api::{is_transient, rejection},
    notice,
    placement::parse_time_limit,
    pretty::dollars,
    render_error,
};

/// The exit code of a failure of ghost's own, as `connect`'s.
const OWN_FAILURE: u8 = 255;
/// Waits before a start whose answer was lost is sent again, under the same
/// key: the last one is past the backend's own limit of 30 s.
const LOST_ANSWER_DELAYS: [u64; 3] = [5, 15, 25];
/// Waits before a delete that failed for a moment is sent again: longer than a
/// backend restart, since a lease that is not deleted is billed until its limit.
const DELETE_DELAYS: [u64; 4] = [1, 5, 15, 25];
/// How long after the start a read replica may not know the new lease yet.
const NEW_LEASE_LAG: Duration = Duration::from_secs(30);

#[derive(Args)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    lease: LeaseArgs,
    /// The lease's time limit, from admission: 90s, 15m, 2h, or minutes without
    /// a unit (at most 12h).
    #[arg(long, value_name = "TIME", default_value = "2h", value_parser = parse_time_limit)]
    max_time: u32,
    /// SSH private key file. You can also use your SSH agent.
    #[arg(short = 'i', long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// The command to run on the builder.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

/// The signals that end a run: each answers its number.
struct Signals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
}

impl Signals {
    fn listen() -> Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt()).context("listen for signals")?,
                terminate: signal(SignalKind::terminate()).context("listen for signals")?,
                hangup: signal(SignalKind::hangup()).context("listen for signals")?,
            })
        }
        #[cfg(windows)]
        Ok(Self {
            interrupt: tokio::signal::windows::ctrl_c().context("listen for Ctrl+C")?,
        })
    }

    /// The number of the next signal: SIGINT 2, SIGTERM 15, SIGHUP 1.
    async fn next(&mut self) -> u8 {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.interrupt.recv() => 2,
                _ = self.terminate.recv() => 15,
                _ = self.hangup.recv() => 1,
            }
        }
        #[cfg(windows)]
        {
            self.interrupt.recv().await;
            2
        }
    }
}

/// How a start went.
enum Start {
    Lease(Uuid),
    /// There is no lease: the backend refused it, or no attempt reached it.
    NoLease(anyhow::Error),
    /// No answer: a lease may run.
    Unknown(anyhow::Error),
}

/// Ask for the lease until it answers or refuses, again after each of
/// `delays`: a lost answer (a timeout, a dropped connection, a 5xx) may hide a
/// running, billed lease, which the same request under the same key answers
/// with. Until an attempt may have reached the backend there is none, so a
/// signal ends the start at once. Answers the signal that came too.
async fn start(
    api: &BuilderApi,
    body: &[u8],
    key: &str,
    asked: Asked,
    delays: &[u64],
    signals: &mut Signals,
) -> (Start, Option<u8>) {
    let mut delays = delays.iter();
    let mut interrupted = None;
    let mut reached = false;
    loop {
        let attempt = api.start(body.to_vec(), key, asked);
        tokio::pin!(attempt);
        let answer = loop {
            tokio::select! {
                biased;
                signal = signals.next(), if interrupted.is_none() => {
                    interrupted = Some(signal);
                    notice("Interrupted; waiting for the lease to delete it");
                }
                answer = &mut attempt => break answer,
            }
        };
        let answer = answer.and_then(|lease| {
            lease["id"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .context("the builder API answered without a lease ID")
        });
        let error = match answer {
            Ok(id) => return (Start::Lease(id), interrupted),
            Err(error) if rejection(&error).is_some() && !is_transient(&error) => {
                return (Start::NoLease(error), interrupted);
            }
            Err(error) => error,
        };
        // Without a connection, nothing was sent.
        reached |= !error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_connect);
        let Some(&delay) = delays.next().filter(|_| reached || interrupted.is_none()) else {
            let ended = if reached {
                Start::Unknown(error)
            } else {
                Start::NoLease(error)
            };
            return (ended, interrupted);
        };
        notice(&format!(
            "No answer to the start; asking again in {delay} s"
        ));
        let pause = sleep(Duration::from_secs(delay));
        tokio::pin!(pause);
        loop {
            tokio::select! {
                biased;
                signal = signals.next(), if interrupted.is_none() => {
                    interrupted = Some(signal);
                    if !reached {
                        return (Start::NoLease(error), interrupted);
                    }
                    notice("Interrupted; waiting for the lease to delete it");
                }
                () = &mut pause => break,
            }
        }
    }
}

/// The SSH endpoint of the ready lease `id`, asked again while the backend does
/// not answer, until `deadline`.
async fn endpoint(api: &BuilderApi, id: Uuid, deadline: Instant) -> Result<SshEndpoint> {
    loop {
        match api.ssh_endpoint(id).await {
            Err(error)
                if is_transient(&error) && Instant::now() + READINESS_POLL_INTERVAL < deadline =>
            {
                sleep(READINESS_POLL_INTERVAL).await;
            }
            answer => return answer,
        }
    }
}

/// Stop ssh, which puts the terminal back when asked to end.
async fn end_ssh(ssh: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = ssh
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        if tokio::time::timeout(Duration::from_secs(5), ssh.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = ssh.kill().await;
}

/// Wait for lease `id` and run the command on it: the exit code, or 128 and the
/// signal's number.
async fn session(
    api: &BuilderApi,
    args: &RunArgs,
    id: Uuid,
    providers: &[Uuid],
    signals: &mut Signals,
) -> Result<u8> {
    let seconds = u64::from(args.max_time);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let lease = tokio::select! {
        biased;
        signal = signals.next() => return Ok(128 + signal),
        lease = api.wait(id, seconds, NEW_LEASE_LAG) => lease?,
    };
    // A backend that honoured the filter answers one of the providers asked
    // for; anything else must not see the command or its input.
    ensure!(
        providers.is_empty() || has_provider(&lease, providers),
        "builder {id} is not from the providers named; the command did not run"
    );
    let identity = checked_identity(args.identity.as_deref())?;
    let endpoint = tokio::select! {
        biased;
        signal = signals.next() => return Ok(128 + signal),
        endpoint = endpoint(api, id, deadline) => endpoint?,
    };
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let tty = if terminal { Tty::Remote } else { Tty::Batch };
    let (mut ssh, _known_hosts) = pinned_ssh(id, &endpoint, identity, tty)?;
    let mut ssh = ssh
        .args(&args.command)
        .spawn()
        .context("run OpenSSH for the builder")?;
    tokio::select! {
        biased;
        signal = signals.next() => {
            end_ssh(&mut ssh).await;
            Ok(128 + signal)
        }
        status = ssh.wait() => Ok(status
            .context("run OpenSSH for the builder")?
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(OWN_FAILURE)),
    }
}

fn has_provider(lease: &Value, providers: &[Uuid]) -> bool {
    lease["provider_id"]
        .as_str()
        .and_then(|id| Uuid::parse_str(id).ok())
        .is_some_and(|id| providers.contains(&id))
}

/// Delete lease `id`, saying its charge when the answer has one.
async fn delete(api: &BuilderApi, id: Uuid) {
    let mut delays = DELETE_DELAYS.iter();
    loop {
        match api.delete(id).await {
            Ok(lease) => {
                notice(&match lease["amount_microusd"].as_u64() {
                    Some(amount) => {
                        format!("Deleted lease {id}, charged {}", dollars(amount))
                    }
                    None => format!("Deleted lease {id}"),
                });
                return;
            }
            Err(error) => {
                if is_transient(&error)
                    && let Some(delay) = delays.next()
                {
                    notice(&format!(
                        "The lease is not deleted yet; trying again in {delay} s"
                    ));
                    sleep(Duration::from_secs(*delay)).await;
                    continue;
                }
                notice(&render_error(&error, Terminal::stderr()));
                notice(&format!(
                    "The lease was not deleted; end it with `ghost builder delete {id}`"
                ));
                return;
            }
        }
    }
}

async fn run(cli: &Cli, args: &RunArgs) -> Result<u8> {
    let api = BuilderApi::new(&cli.globals.api_url, cli.globals.seed_file.as_deref())?;
    checked_identity(args.identity.as_deref())?;
    let (body, providers) = lease_body(cli, &args.lease, u64::from(args.max_time)).await?;
    let key = crate::fresh_idempotency_key();
    let mut signals = Signals::listen()?;
    let (started, interrupted) = start(
        &api,
        &body,
        &key,
        Asked::of(&args.lease),
        &LOST_ANSWER_DELAYS,
        &mut signals,
    )
    .await;
    let id = match started {
        Start::Lease(id) => id,
        Start::NoLease(error) => {
            let error = args.lease.filter.explain(error);
            let Some(signal) = interrupted else {
                return Err(error);
            };
            notice(&render_error(&error, Terminal::stderr()));
            return Ok(128 + signal);
        }
        Start::Unknown(error) => {
            notice(&render_error(&error, Terminal::stderr()));
            notice(
                "A lease may be running and billed. Look with `ghost builder list` and end it \
                 with `ghost builder delete <id>`",
            );
            return Ok(OWN_FAILURE);
        }
    };
    notice(&format!("lease {id}"));
    let outcome = match interrupted {
        Some(signal) => Ok(128 + signal),
        None => session(&api, args, id, &providers, &mut signals).await,
    };
    if let Err(error) = &outcome {
        notice(&render_error(error, Terminal::stderr()));
    }
    delete(&api, id).await;
    Ok(outcome.unwrap_or(OWN_FAILURE))
}

/// Run `ghost builder run`, whose output and exit code are the remote
/// command's. Returns `None` for all other commands.
pub async fn run_builder_run(cli: &Cli) -> Option<u8> {
    let Command::Builder {
        command: BuilderCommand::Run(args),
    } = &cli.command
    else {
        return None;
    };
    Some(match Box::pin(run(cli, args)).await {
        Ok(code) => code,
        Err(error) => {
            notice(&render_error(&error, Terminal::stderr()));
            OWN_FAILURE
        }
    })
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderValue;
    use tokio::net::TcpListener;

    use super::{super::BuilderCredential, *};
    use crate::api::{http_client_builder, parse_base_url};

    /// A start at `url` that is tried twice more, at once.
    async fn started(url: &str) -> Start {
        let api = BuilderApi {
            base: parse_base_url(url).unwrap(),
            client: http_client_builder(crate::release())
                .unwrap()
                .no_proxy()
                .build()
                .unwrap(),
            credential: BuilderCredential::BuildKey(HeaderValue::from_static("Bearer test")),
        };
        let mut signals = Signals::listen().unwrap();
        let key = "a-test-start-key";
        let asked = Asked {
            tier: crate::builder::Tier::K2,
            filtered: false,
        };
        start(&api, b"{}", key, asked, &[0, 0], &mut signals)
            .await
            .0
    }

    #[tokio::test]
    async fn only_a_start_that_connected_may_have_left_a_lease() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        assert!(matches!(started(&url).await, Start::NoLease(_)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        assert!(matches!(started(&url).await, Start::Unknown(_)));
    }
}
