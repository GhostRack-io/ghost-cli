//! `ghost radicle` (item 328b): link this device's Radicle identity to the
//! account and enable paid CI for a repository, through the Radicle CI
//! app (`radicle_ci`).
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
