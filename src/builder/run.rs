//! `ghost builder run` (item 402): a lease for one command, deleted on every
//! way out once there is a lease ID.

use std::{ffi::OsString, io::IsTerminal as _, path::PathBuf, time::Duration};

use anyhow::{Context as _, Result, ensure};
use clap::Args;
use serde_json::Value;
use tokio::{process::Child, time::sleep};
use uuid::Uuid;

use super::{
    BuilderApi, BuilderCommand, LeaseArgs, Tty, checked_identity, lease_body, ssh_command,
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
/// Waits before a delete that failed for a moment is sent again.
const DELETE_DELAYS: [u64; 3] = [1, 2, 3];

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
    /// The backend refused it: there is no lease.
    Refused(anyhow::Error),
    /// No answer: a lease may run.
    Unknown(anyhow::Error),
}

/// Ask for the lease until it answers or refuses: a lost answer (a timeout, a
/// dropped connection, a 5xx) may hide a running, billed lease, which the same
/// request under the same key answers with.
async fn start(api: &BuilderApi, body: &[u8], key: &str) -> Start {
    let mut delays = LOST_ANSWER_DELAYS.iter();
    loop {
        let answer = api.start(body.to_vec(), key).await.and_then(|lease| {
            lease["id"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .context("the builder API answered without a lease ID")
        });
        let error = match answer {
            Ok(id) => return Start::Lease(id),
            Err(error) if rejection(&error).is_some() && !is_transient(&error) => {
                return Start::Refused(error);
            }
            Err(error) => error,
        };
        let Some(delay) = delays.next() else {
            return Start::Unknown(error);
        };
        notice(&format!(
            "No answer to the start; asking again in {delay} s"
        ));
        sleep(Duration::from_secs(*delay)).await;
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
    cli: &Cli,
    api: &BuilderApi,
    args: &RunArgs,
    id: Uuid,
    providers: &[Uuid],
    signals: &mut Signals,
) -> Result<u8> {
    let lease = tokio::select! {
        biased;
        signal = signals.next() => return Ok(128 + signal),
        lease = api.wait(id, u64::from(args.max_time)) => lease?,
    };
    // A backend that honoured the filter answers one of the providers asked
    // for; anything else must not see the command or its input.
    ensure!(
        providers.is_empty() || has_provider(&lease, providers),
        "builder {id} is not from the providers named; the command did not run"
    );
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let (mut ssh, _known_hosts) = tokio::select! {
        biased;
        signal = signals.next() => return Ok(128 + signal),
        ssh = ssh_command(
            &cli.globals.api_url,
            cli.globals.seed_file.as_deref(),
            id,
            args.identity.as_deref(),
            if terminal { Tty::Remote } else { Tty::Batch },
        ) => ssh?,
    };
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
    let mut interrupted = None;
    let started = {
        let start = start(&api, &body, &key);
        tokio::pin!(start);
        loop {
            tokio::select! {
                biased;
                signal = signals.next(), if interrupted.is_none() => {
                    interrupted = Some(signal);
                    notice("Interrupted; waiting for the lease to delete it");
                }
                started = &mut start => break started,
            }
        }
    };
    let id = match started {
        Start::Lease(id) => id,
        Start::Refused(error) => {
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
        None => session(cli, &api, args, id, &providers, &mut signals).await,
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
