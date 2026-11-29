//! `ghost radicle` (item 328b): link this device's Radicle identity to the
//! account and enable paid CI for a repository, through the Radicle CI
//! app (`radicle_ci`); read its runs (item 328c1).
//!
//! `ghost radicle link` reads the DID with `rad self --did`, asks for a
//! challenge, signs its exact message with OpenSSH's `ssh-keygen -Y sign
//! -n ghostrack-radicle-link` (through the agent with the key `rad self
//! --ssh-key` names; without one in the agent, with the key file, which
//! asks for its passphrase) and sends the signature.
use std::{
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context as _, Result, bail};
use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{ApiClient, fresh_idempotency_key, parse_idempotency_key};

/// The app's name.
pub(crate) const APP: &str = "radicle_ci";

/// The namespace the link's signature is made in.
pub(crate) const NAMESPACE: &str = "ghostrack-radicle-link";

#[derive(Subcommand)]
pub(crate) enum RadicleCommand {
    /// Link this device's Radicle identity to your account.
    Link {
        /// Signed request key. Generated when omitted.
        #[arg(long, value_parser = parse_idempotency_key)]
        idempotency_key: Option<String>,
    },
    /// Your linked Radicle identities.
    Ids,
    /// Unlink a Radicle identity.
    Unlink {
        /// The identity's DID (`did:key:z6Mk…`).
        did: String,
        /// Signed request key. Generated when omitted.
        #[arg(long, value_parser = parse_idempotency_key)]
        idempotency_key: Option<String>,
    },
    /// Paid CI for your repositories.
    Ci {
        #[command(subcommand)]
        command: CiCommand,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Tier {
    #[value(name = "2k")]
    Two,
    #[value(name = "4k")]
    Four,
    #[value(name = "8k")]
    Eight,
    #[value(name = "16k")]
    Sixteen,
}

impl Tier {
    const fn key(self) -> &'static str {
        match self {
            Self::Two => "2k",
            Self::Four => "4k",
            Self::Eight => "8k",
            Self::Sixteen => "16k",
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum CiCommand {
    /// Enable paid CI for a repository you are a delegate of.
    Enable {
        /// The repository ID (`rad:z…`).
        rid: String,
        /// The builders' tier its runs take.
        #[arg(long, value_enum, default_value = "4k")]
        tier: Tier,
        /// Signed request key. Generated when omitted.
        #[arg(long, value_parser = parse_idempotency_key)]
        idempotency_key: Option<String>,
    },
    /// Disable paid CI for a repository.
    Disable {
        /// The repository ID (`rad:z…`).
        rid: String,
        /// Signed request key. Generated when omitted.
        #[arg(long, value_parser = parse_idempotency_key)]
        idempotency_key: Option<String>,
    },
    /// Your repositories with paid CI.
    List,
    /// Our CI node's DID and NID.
    Node,
    /// A repository's runs, newest first.
    Runs {
        /// The repository ID (`rad:z…`).
        rid: String,
        /// How many.
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: u32,
    },
    /// A run's status and steps.
    Run {
        /// The run's ID.
        id: uuid::Uuid,
    },
    /// A run's log.
    Log {
        /// The run's ID.
        id: uuid::Uuid,
        /// Only this step.
        #[arg(long)]
        step: Option<u32>,
    },
}

/// The first 7 digits of a commit.
fn short(value: &Value) -> Value {
    value.as_str().map_or(Value::Null, |commit| {
        json!(commit.get(..7).unwrap_or(commit))
    })
}

/// A run as `ghost radicle ci runs` lists it.
fn run_row(run: &Value) -> Value {
    let mut row = json!({
        "id": run["id"],
        "event": run["event"],
        "commit": short(&run["commit"]),
        "outcome": if run["outcome"].is_null() { run["state"].clone() } else { run["outcome"].clone() },
        "reason": run["reason"],
        "tier": run["tier"],
        "seconds": run["seconds"],
        "received_at": run["received_at"],
    });
    if !run["amount_microusd"].is_null() {
        row["amount_microusd"] = run["amount_microusd"].clone();
    }
    row
}

/// A run as `ghost radicle ci run` shows it: its facts and its steps.
fn run_view(run: &Value) -> Value {
    let mut view = run_row(run);
    view["commit"] = run["commit"].clone();
    view["rid"] = run["rid"].clone();
    view["patch"] = run["patch"].clone();
    view["state"] = run["state"].clone();
    view["image"] = run["image"].clone();
    view["image_digest"] = run["image_digest"].clone();
    view["started_at"] = run["started_at"].clone();
    view["ended_at"] = run["ended_at"].clone();
    view["steps"] = Value::Array(
        run["steps"]
            .as_array()
            .map(|steps| {
                steps
                    .iter()
                    .map(|step| {
                        json!({
                            "number": step["number"],
                            "name": step["name"],
                            "exit_code": step["exit_code"],
                            "timed_out": step["timed_out"],
                            "started_at": step["started_at"],
                            "ended_at": step["ended_at"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    );
    view
}

/// A run's log as its text: each step's kept output under its name, or
/// the reason it did not run.
pub(crate) fn log_text(output: &Value) -> Option<String> {
    use std::fmt::Write as _;

    let steps = output["steps"].as_array()?;
    let mut text = String::new();
    for step in steps {
        let number = step["number"].as_i64().unwrap_or_default();
        let name = step["name"].as_str().unwrap_or_default();
        let _ = writeln!(text, "== {number} {name}");
        let log = step["log"].as_str().unwrap_or_default();
        text.push_str(log);
        if !log.is_empty() && !log.ends_with('\n') {
            text.push('\n');
        }
    }
    if let Some(reason) = output["reason"].as_str() {
        text.push_str(reason);
        text.push('\n');
    }
    Some(crate::escape_control_keeping_lines(text.trim_end()).into_owned())
}

/// The text `ghost radicle ci log` prints for reading.
pub(crate) fn raw_output(command: &RadicleCommand, output: &Value) -> Option<String> {
    match command {
        RadicleCommand::Ci {
            command: CiCommand::Log { .. },
        } => log_text(output),
        _ => None,
    }
}

/// An identifier's route segment: its `z…`, checked.
fn segment<'a>(text: &'a str, prefix: &str, what: &str) -> Result<&'a str> {
    let segment = text.strip_prefix(prefix).unwrap_or(text);
    if segment.len() < 2
        || !segment.starts_with('z')
        || !segment.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        bail!("{what} is {prefix}z…");
    }
    Ok(segment)
}

pub(crate) async fn execute(api: &ApiClient, command: &RadicleCommand) -> Result<Value> {
    match command {
        RadicleCommand::Link { idempotency_key } => {
            link(api, "rad", "ssh-keygen", idempotency_key.as_deref()).await
        }
        RadicleCommand::Ids => api.app(APP, "GET", "/links", None, None).await,
        RadicleCommand::Unlink {
            did,
            idempotency_key,
        } => {
            let segment = segment(did, "did:key:", "a DID")?;
            api.app(
                APP,
                "DELETE",
                &format!("/links/{segment}"),
                None,
                idempotency_key.as_deref(),
            )
            .await
        }
        RadicleCommand::Ci { command } => match command {
            CiCommand::Enable {
                rid,
                tier,
                idempotency_key,
            } => {
                let segment = segment(rid, "rad:", "a repository ID")?;
                api.app(
                    APP,
                    "POST",
                    &format!("/repositories/{segment}/enable"),
                    Some(&json!({ "tier": tier.key() })),
                    idempotency_key.as_deref(),
                )
                .await
            }
            CiCommand::Disable {
                rid,
                idempotency_key,
            } => {
                let segment = segment(rid, "rad:", "a repository ID")?;
                api.app(
                    APP,
                    "POST",
                    &format!("/repositories/{segment}/disable"),
                    None,
                    idempotency_key.as_deref(),
                )
                .await
            }
            CiCommand::List => api.app(APP, "GET", "/repositories", None, None).await,
            CiCommand::Runs { rid, limit } => {
                let segment = segment(rid, "rad:", "a repository ID")?;
                let listed = api
                    .app(
                        APP,
                        "GET",
                        &format!("/runs?rid=rad:{segment}&limit={limit}"),
                        None,
                        None,
                    )
                    .await?;
                Ok(Value::Array(
                    listed["runs"]
                        .as_array()
                        .map(|runs| runs.iter().map(run_row).collect())
                        .unwrap_or_default(),
                ))
            }
            CiCommand::Run { id } => {
                let run = api
                    .app(APP, "GET", &format!("/runs/{id}"), None, None)
                    .await?;
                Ok(run_view(&run))
            }
            CiCommand::Log { id, step } => {
                let path = match step {
                    Some(step) => format!("/runs/{id}/log?step={step}"),
                    None => format!("/runs/{id}/log"),
                };
                api.app(APP, "GET", &path, None, None).await
            }
            CiCommand::Node => {
                let node = api.app(APP, "GET", "/node", None, None).await?;
                Ok(json!({
                    "did": node["did"],
                    "nid": node["nid"],
                    "allow": node["allow"],
                }))
            }
        },
    }
}

/// Run `program args`, its output read; the error names a missing program.
async fn output(program: &str, args: &[&str], what: &str) -> Result<String> {
    let ran = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await;
    let ran = match ran {
        Ok(ran) => ran,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{program} is not installed; ghost radicle link needs {what}")
        }
        Err(error) => return Err(error).with_context(|| format!("{program} did not run")),
    };
    if !ran.status.success() {
        bail!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&ran.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&ran.stdout).trim().to_owned())
}

/// This device's DID, from `rad self --did`.
pub(crate) async fn own_did(rad: &str) -> Result<String> {
    let did = output(rad, &["self", "--did"], "Radicle's CLI").await?;
    if !did.starts_with("did:key:z") {
        bail!("rad self --did answered no DID");
    }
    Ok(did)
}

/// Radicle's key file: `$RAD_HOME/keys/radicle`, else
/// `~/.radicle/keys/radicle`.
fn key_file() -> Option<PathBuf> {
    let home = std::env::var_os("RAD_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".radicle")))?;
    Some(home.join("keys").join("radicle"))
}

/// Sign `message` with `ssh-keygen -Y sign` in [`NAMESPACE`]: through the
/// agent with `public_key` (an `ssh-ed25519 …` line), else with the key
/// file `fallback`, whose passphrase `ssh-keygen` asks for on the
/// terminal. The armored signature.
///
/// # Errors
///
/// When `ssh-keygen` is missing or neither way signs.
pub(crate) async fn sign(
    ssh_keygen: &str,
    message: &str,
    public_key: Option<&str>,
    fallback: Option<&Path>,
) -> Result<String> {
    let work = tempfile::tempdir().context("a temporary directory")?;
    let challenge = work.path().join("challenge");
    std::fs::write(&challenge, message)?;
    let signature = work.path().join("challenge.sig");
    let challenge_arg = challenge.to_string_lossy().into_owned();
    if let Some(public_key) = public_key {
        let public = work.path().join("radicle.pub");
        std::fs::write(&public, format!("{}\n", public_key.trim()))?;
        let public_arg = public.to_string_lossy().into_owned();
        let through_agent = tokio::process::Command::new(ssh_keygen)
            .args([
                "-q",
                "-Y",
                "sign",
                "-f",
                &public_arg,
                "-n",
                NAMESPACE,
                &challenge_arg,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        match through_agent {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                bail!(
                    "{ssh_keygen} is not installed; ghost radicle link needs OpenSSH's ssh-keygen"
                )
            }
            Ok(status) if status.success() => {
                return Ok(std::fs::read_to_string(&signature)?);
            }
            _ => {}
        }
    }
    let Some(fallback) = fallback.filter(|path| path.exists()) else {
        bail!(
            "no Radicle key signed the challenge: the agent holds none, and there is no key file"
        );
    };
    let fallback_arg = fallback.to_string_lossy().into_owned();
    // The terminal is ssh-keygen's: it asks for the key's passphrase.
    let with_file = tokio::process::Command::new(ssh_keygen)
        .args([
            "-q",
            "-Y",
            "sign",
            "-f",
            &fallback_arg,
            "-n",
            NAMESPACE,
            &challenge_arg,
        ])
        .stdout(Stdio::null())
        .status()
        .await;
    match with_file {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{ssh_keygen} is not installed; ghost radicle link needs OpenSSH's ssh-keygen")
        }
        Ok(status) if status.success() => Ok(std::fs::read_to_string(&signature)?),
        Ok(status) => bail!("ssh-keygen -Y sign failed ({status})"),
        Err(error) => Err(error).context("ssh-keygen did not run"),
    }
}

/// The key of a link's challenge request, derived from the link's own: a
/// retry under the link's key gets the same challenge back, and the same
/// key signs it the same way (Ed25519 signatures are deterministic), so
/// the link request is the same too.
pub(crate) fn challenge_key(key: &str) -> String {
    format!("radicle-link-challenge-{:x}", Sha256::digest(key))
}

async fn link(
    api: &ApiClient,
    rad: &str,
    ssh_keygen: &str,
    idempotency_key: Option<&str>,
) -> Result<Value> {
    let did = own_did(rad).await?;
    let public_key = output(rad, &["self", "--ssh-key"], "Radicle's CLI")
        .await
        .ok();
    let key = idempotency_key.map_or_else(fresh_idempotency_key, str::to_owned);
    let challenge = api
        .app(
            APP,
            "POST",
            "/links/challenge",
            Some(&json!({})),
            Some(&challenge_key(&key)),
        )
        .await?;
    let Some(message) = challenge["message"].as_str() else {
        bail!("the challenge has no message");
    };
    let signature = sign(
        ssh_keygen,
        message,
        public_key.as_deref(),
        key_file().as_deref(),
    )
    .await?;
    let linked = api
        .app(
            APP,
            "POST",
            "/links",
            Some(&json!({
                "challenge_id": challenge["challenge_id"],
                "did": did,
                "signature": signature,
            })),
            Some(&key),
        )
        .await?;
    Ok(json!({ "did": linked["did"], "linked_at": linked["linked_at"] }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn which(program: &str) -> bool {
        std::process::Command::new(program)
            .arg("-?")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    /// A key file made with `ssh-keygen`, signing a challenge as `ghost
    /// radicle link` does when the agent holds no key; `ssh-keygen -Y
    /// verify` takes the signature in our namespace only.
    #[tokio::test]
    async fn a_challenge_is_signed_with_the_key_file_in_our_namespace() {
        if !which("ssh-keygen") {
            eprintln!("skipped: no ssh-keygen");
            return;
        }
        let work = tempfile::tempdir().unwrap();
        let key = work.path().join("radicle");
        let made = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(made.success());
        let message = "GhostRack Radicle identity link\naccount: 0195\nnonce: abc\n";
        // No key for the agent: the key file signs.
        let signature = sign("ssh-keygen", message, None, Some(&key)).await.unwrap();
        assert!(signature.starts_with("-----BEGIN SSH SIGNATURE-----"));
        let public = std::fs::read_to_string(work.path().join("radicle.pub")).unwrap();
        let signers = work.path().join("allowed");
        std::fs::write(
            &signers,
            format!(
                "me {}\n",
                public.split(' ').take(2).collect::<Vec<_>>().join(" ")
            ),
        )
        .unwrap();
        let signature_file = work.path().join("signature");
        std::fs::write(&signature_file, &signature).unwrap();
        let verify = |namespace: &str| {
            let mut child = std::process::Command::new("ssh-keygen")
                .args(["-q", "-Y", "verify", "-f"])
                .arg(&signers)
                .args(["-I", "me", "-n", namespace, "-s"])
                .arg(&signature_file)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            std::io::Write::write_all(child.stdin.as_mut().unwrap(), message.as_bytes()).unwrap();
            child.wait().unwrap().success()
        };
        assert!(verify(NAMESPACE));
        assert!(!verify("git"));
        // Neither an agent nor a key file: refused.
        let missing = work.path().join("missing");
        let refused = sign("ssh-keygen", message, None, Some(&missing)).await;
        assert!(refused.unwrap_err().to_string().contains("no Radicle key"));
    }

    #[tokio::test]
    async fn a_missing_rad_or_ssh_keygen_is_named() {
        let error = own_did("rad-missing-328b").await.unwrap_err().to_string();
        assert!(
            error.contains(
                "rad-missing-328b is not installed; ghost radicle link needs Radicle's CLI"
            ),
            "{error}"
        );
        let error = sign(
            "ssh-keygen-missing-328b",
            "m",
            Some("ssh-ed25519 AAAA x"),
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(
                "ssh-keygen-missing-328b is not installed; ghost radicle link needs OpenSSH's ssh-keygen"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_link_s_challenge_key_is_its_own_and_valid() {
        let key = challenge_key("a-stable-radicle-key");
        assert_eq!(key, challenge_key("a-stable-radicle-key"));
        assert_ne!(key, challenge_key("another-radicle-key"));
        assert_eq!(parse_idempotency_key(&key), Ok(key.clone()));
        let longest = challenge_key(&"k".repeat(128));
        assert_eq!(parse_idempotency_key(&longest), Ok(longest.clone()));
    }

    #[test]
    fn runs_are_listed_tersely_and_a_log_reads_as_its_text() {
        let run = json!({
            "id": "0190a000-0000-7000-8000-000000000001", "rid": "rad:z12dPTxbQDyLdo8LYURqVH3jJHmy",
            "event": "push", "commit": "e676f3f830ba0cf5b15df37d90cd3a3de0b18247",
            "state": "done", "outcome": "failure", "reason": "Step 2 (test) failed (exit 101).",
            "tier": "4k", "seconds": 52, "amount_microusd": 723, "received_at": "2026-11-29T10:00:00Z",
            "image": "rust:1.91", "image_digest": "sha256:ab", "patch": null,
            "started_at": "2026-11-29T10:00:05Z", "ended_at": "2026-11-29T10:00:57Z",
            "steps": [{"number": 1, "name": "build", "exit_code": 0, "timed_out": false,
                       "started_at": null, "ended_at": null, "log_bytes": 9}],
        });
        let row = run_row(&run);
        assert_eq!(row["commit"], "e676f3f");
        assert_eq!(row["outcome"], "failure");
        assert_eq!(row["amount_microusd"], 723);
        assert!(row.get("image").is_none());
        // Another account's: no amount; unfinished: its state.
        let mut theirs = run.clone();
        theirs["amount_microusd"] = Value::Null;
        theirs["outcome"] = Value::Null;
        theirs["state"] = json!("running");
        let row = run_row(&theirs);
        assert!(row.get("amount_microusd").is_none());
        assert_eq!(row["outcome"], "running");
        let view = run_view(&run);
        assert_eq!(view["commit"], "e676f3f830ba0cf5b15df37d90cd3a3de0b18247");
        assert_eq!(view["steps"][0]["name"], "build");
        assert!(view["steps"][0].get("log_bytes").is_none());
        let log = json!({
            "id": run["id"], "outcome": "failure", "reason": "Step 2 (test) failed (exit 101).",
            "steps": [{"number": 1, "name": "build", "log": "Compiling x\n"},
                      {"number": 2, "name": "test", "log": "test a ... FAILED\u{1b}[0m"}],
        });
        assert_eq!(
            log_text(&log).unwrap(),
            "== 1 build\nCompiling x\n== 2 test\ntest a ... FAILED\\u{1b}[0m\nStep 2 (test) failed (exit 101)."
        );
        let not_run =
            json!({"outcome": "not_run", "reason": "Not run: free runs start soon.", "steps": []});
        assert_eq!(
            log_text(&not_run).unwrap(),
            "Not run: free runs start soon."
        );
    }

    #[test]
    fn identifiers_are_route_segments() {
        assert_eq!(
            segment(
                "rad:z12dPTxbQDyLdo8LYURqVH3jJHmy",
                "rad:",
                "a repository ID"
            )
            .unwrap(),
            "z12dPTxbQDyLdo8LYURqVH3jJHmy"
        );
        assert_eq!(
            segment("z6MkpC9S", "did:key:", "a DID").unwrap(),
            "z6MkpC9S"
        );
        assert!(segment("rad:z12/../x", "rad:", "a repository ID").is_err());
        assert!(segment("did:web:example", "did:key:", "a DID").is_err());
    }
}
