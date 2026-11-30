//! `ghost nixos builder`: the steps a leased builder runs for a remote
//! build (item 323g4), hidden from help. They need no account key: `fetch`
//! exports a hosted public flake as a local deploy exports its source,
//! `build` builds the given source, `send` publishes with the one
//! generation's upload grant the platform wrote beside it. Each prints one
//! JSON object.
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use clap::Subcommand;
use ghostrack_client_api::flake_ref;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::process::Command;

use super::{
    archive::{self, Archive, Grant},
    build, client,
};

/// The most source a remote build takes (its compressed `tar.zst`), the
/// Nix app's bound.
const MAXIMUM_SOURCE: u64 = 64 * 1024 * 1024;

#[derive(Subcommand)]
pub(crate) enum BuilderCommand {
    /// Fetch a public hosted flake at one commit and export its source.
    Fetch {
        /// The reference, as `ghost nixos build --flake-ref` takes it,
        /// without `#NAME`.
        #[arg(long)]
        flake_ref: String,
        /// Where the source goes, as `tar.zst`.
        #[arg(long)]
        out: PathBuf,
    },
    /// Build a source archive's NixOS configuration and pack its generation.
    Build {
        /// The flake source as `tar.zst`, as `ghost nixos deploy` exports it.
        #[arg(long)]
        source: PathBuf,
        /// Name under nixosConfigurations.
        #[arg(long)]
        configuration: String,
        /// Directory for the generation archive and its figures.
        #[arg(long)]
        out: PathBuf,
    },
    /// Send a packed generation to its location with an upload grant.
    Send {
        /// The directory `build` wrote.
        #[arg(long)]
        archive: PathBuf,
        /// JSON file with the generation's upload grant.
        #[arg(long)]
        grant_file: PathBuf,
    },
}

pub(crate) async fn execute(command: &BuilderCommand) -> Result<Value> {
    match command {
        BuilderCommand::Fetch { flake_ref, out } => {
            Ok(serde_json::to_value(fetch(flake_ref, out, false).await?)?)
        }
        BuilderCommand::Build {
            source,
            configuration,
            out,
        } => build_source(source, configuration, out).await,
        BuilderCommand::Send {
            archive,
            grant_file,
        } => send(archive, grant_file).await,
    }
}

async fn build_source(source: &Path, configuration: &str, out: &Path) -> Result<Value> {
    let bytes = tokio::fs::read(source)
        .await
        .context("read the source archive")?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let tree = tempfile::Builder::new()
        .prefix("ghost-nixos-source-")
        .tempdir()?;
    let status = Command::new("tar")
        .args(["--zstd", "--no-same-owner", "-xf"])
        .arg(source)
        .arg("-C")
        .arg(tree.path())
        .kill_on_drop(true)
        .status()
        .await
        .context("start tar")?;
    ensure!(
        status.success(),
        "the source archive did not unpack ({status})"
    );
    let locked = build::lock(tree.path()).await?;
    let candidate = build::local(locked, configuration).await?;
    let archive = archive::prepare_with_source(&client()?, &candidate, &digest, source).await?;
    ensure!(
        archive.source_sha256 == digest,
        "the packed source differs from the given one"
    );
    let figures = archive.persist(out)?;
    Ok(serde_json::to_value(figures)?)
}

/// What `fetch` prints.
#[derive(Debug, Serialize)]
pub(super) struct Fetched {
    pub source_sha256: String,
    pub source_bytes: u64,
    /// The locked URL Nix fetched, with its commit.
    pub source_ref: String,
    pub commit: String,
}

/// Fetch `reference` with Nix, which needs its `flake.lock` complete, and
/// export the locked source to `out`. Public repositories only: Git asks
/// for no credentials and Nix is given none. `allow_local` lets a test
/// fetch a `git+file:` fixture.
pub(super) async fn fetch(reference: &str, out: &Path, allow_local: bool) -> Result<Fetched> {
    let checked = if allow_local && reference.starts_with("git+file:") {
        None
    } else {
        Some(flake_ref::check(reference).map_err(|error| anyhow::anyhow!(error))?)
    };
    let scratch = tempfile::Builder::new()
        .prefix("ghost-nixos-fetch-")
        .tempdir()?;
    let output = build::run(
        build::nix()
            .args(["flake", "metadata", "--json", "--refresh"])
            .args([
                "--no-write-lock-file",
                "--no-update-lock-file",
                "--no-use-registries",
            ])
            // No credentials: none from Nix, and Git asks for none.
            .args(["--option", "access-tokens", ""])
            .args(["--option", "netrc-file", "/dev/null"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "")
            .env("SSH_ASKPASS", "")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .current_dir(scratch.path())
            .arg("--")
            .arg(reference),
        "nix flake metadata",
    )
    .await?;
    let metadata: build::Flake =
        serde_json::from_slice(&output).context("read Nix flake metadata")?;
    let commit = metadata
        .revision
        .clone()
        .filter(|commit| flake_ref::is_commit(commit))
        .context("the fetched flake has no Git commit")?;
    ensure!(
        metadata.locked.rev.as_deref() == Some(commit.as_str()),
        "the fetched flake's commit is not the locked one"
    );
    if let Some(wanted) = checked
        .as_ref()
        .and_then(|checked| checked.commit.as_deref())
    {
        ensure!(wanted == commit, "Nix fetched {commit}, not {wanted}");
    }
    let root = metadata
        .path
        .to_str()
        .and_then(build::store_basename)
        .map(|_| metadata.path.clone())
        .context("the fetched flake has no valid store path")?;
    // Kept from garbage collection while it is exported.
    let mut add_root = Command::new("nix-store");
    add_root
        .kill_on_drop(true)
        .args(["--realise", "--add-root"])
        .arg(scratch.path().join("source"))
        .arg("--indirect")
        .arg(&root);
    build::run(&mut add_root, "protect the fetched flake source").await?;
    let directory = match checked.as_ref().and_then(|checked| checked.dir.as_deref()) {
        Some(dir) => root.join(dir),
        None => root.clone(),
    };
    let canonical = directory
        .canonicalize()
        .context("the flake's directory is not in the repository")?;
    ensure!(
        canonical.starts_with(&root),
        "the flake's directory leaves the repository"
    );
    ensure!(
        canonical.join("flake.nix").is_file() && canonical.join("flake.lock").is_file(),
        "the repository has no flake.nix and flake.lock there; commit flake.lock"
    );
    archive::export_source(out, &canonical).await?;
    let bytes = tokio::fs::read(out)
        .await
        .context("read the exported source")?;
    let length = bytes.len() as u64;
    ensure!(
        within_limit(length),
        "the flake source archive exceeds 64 MiB, the most a remote build takes"
    );
    Ok(Fetched {
        source_sha256: format!("{:x}", Sha256::digest(&bytes)),
        source_bytes: length,
        source_ref: metadata.url,
        commit,
    })
}

/// Whether an exported source of `length` bytes is one a build takes.
fn within_limit(length: u64) -> bool {
    (1..=MAXIMUM_SOURCE).contains(&length)
}

async fn send(directory: &Path, grant_file: &Path) -> Result<Value> {
    let grant: Grant = serde_json::from_slice(
        &tokio::fs::read(grant_file)
            .await
            .context("read the upload grant")?,
    )
    .context("invalid Nix upload grant")?;
    let archive = Archive::open(directory)?;
    let generation = archive.send_with(&client()?, &grant).await?;
    Ok(json!({"generation_id": generation, "root_path": archive.figures().root_path}))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[derive(clap::Parser)]
    struct Probe {
        #[command(subcommand)]
        command: BuilderCommand,
    }

    #[test]
    fn the_steps_parse_as_the_runner_calls_them() {
        let parsed = Probe::try_parse_from([
            "builder",
            "build",
            "--source",
            "/home/ci/builds/b/source.tar.zst",
            "--configuration",
            "web",
            "--out",
            "/home/ci/builds/b/out",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            BuilderCommand::Build { ref configuration, .. } if configuration == "web"
        ));
        let parsed = Probe::try_parse_from([
            "builder",
            "send",
            "--archive",
            "/home/ci/builds/b/out",
            "--grant-file",
            "/home/ci/builds/b/grant.json",
        ])
        .unwrap();
        assert!(matches!(parsed.command, BuilderCommand::Send { .. }));
    }

    #[test]
    fn fetch_parses_as_the_runner_calls_it() {
        let parsed = Probe::try_parse_from([
            "builder",
            "fetch",
            "--flake-ref",
            "github:org/repo",
            "--out",
            "/home/ci/builds/b/source.tar.zst",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            BuilderCommand::Fetch { ref flake_ref, .. } if flake_ref == "github:org/repo"
        ));
    }

    #[test]
    fn a_source_over_the_limit_is_refused() {
        assert!(within_limit(1));
        assert!(within_limit(MAXIMUM_SOURCE));
        assert!(!within_limit(MAXIMUM_SOURCE + 1));
        assert!(!within_limit(0));
    }

    #[tokio::test]
    async fn fetch_refuses_a_local_reference_before_nix() {
        let out = tempfile::tempdir().unwrap();
        for reference in ["git+file:///srv/repo", "path:/srv/repo", "github:o/r#web"] {
            let error = fetch(reference, &out.path().join("source.tar.zst"), false)
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("nix"), "{reference}: {error}");
        }
    }

    #[test]
    fn build_prints_the_figures_the_runner_reads() {
        let figures = archive::Figures {
            root_path: "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-system".into(),
            manifest_sha256: "ab".repeat(32),
            source_sha256: "cd".repeat(32),
        };
        assert_eq!(
            serde_json::to_value(&figures).unwrap(),
            json!({
                "root_path": "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-system",
                "manifest_sha256": "ab".repeat(32),
                "source_sha256": "cd".repeat(32),
            })
        );
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;

    const FLAKE: &str = r#"{
  outputs = { self }: { nixosConfigurations = { }; };
}
"#;
    const LOCK: &str = r#"{"nodes":{"root":{}},"root":"root","version":7}
"#;

    async fn git(directory: &Path, args: &[&str]) -> Result<String> {
        let output = build::run(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=fixture",
                    "-c",
                    "user.email=fixture@example.org",
                ])
                .args(args)
                .current_dir(directory),
            "git",
        )
        .await?;
        Ok(String::from_utf8(output)?.trim().to_owned())
    }

    /// A Git repository with a flake on `main` and one without its lock
    /// file on `unlocked`.
    async fn fixture() -> Result<tempfile::TempDir> {
        let repository = tempfile::tempdir()?;
        let path = repository.path();
        git(path, &["init", "--quiet", "--initial-branch=main"]).await?;
        std::fs::write(path.join("flake.nix"), FLAKE)?;
        std::fs::write(path.join("flake.lock"), LOCK)?;
        git(path, &["add", "flake.nix", "flake.lock"]).await?;
        git(path, &["commit", "--quiet", "-m", "flake"]).await?;
        git(path, &["checkout", "--quiet", "-b", "unlocked"]).await?;
        git(path, &["rm", "--quiet", "flake.lock"]).await?;
        git(path, &["commit", "--quiet", "-m", "no lock"]).await?;
        git(path, &["checkout", "--quiet", "main"]).await?;
        Ok(repository)
    }

    #[tokio::test]
    #[ignore = "requires Nix, Git, GNU tar and zstd"]
    async fn a_fetched_branch_is_its_commit_exported_as_a_local_deploy_exports_it() -> Result<()> {
        let repository = fixture().await?;
        let path = repository.path();
        let head = git(path, &["rev-parse", "main"]).await?;
        let out = tempfile::tempdir()?;
        let fetched_file = out.path().join("fetched.tar.zst");
        let reference = format!("git+file://{}?ref=main", path.display());
        let fetched = fetch(&reference, &fetched_file, true).await?;
        // The branch resolved to its commit, recorded with the locked URL.
        assert_eq!(fetched.commit, head);
        assert!(fetched.source_ref.contains(&head), "{}", fetched.source_ref);
        // The same archive as a local export of the same commit.
        let locked = build::lock(path).await?;
        let local_file = out.path().join("local.tar.zst");
        archive::export_source(&local_file, &locked.source).await?;
        let local = std::fs::read(&local_file)?;
        assert_eq!(std::fs::read(&fetched_file)?, local);
        assert_eq!(
            fetched.source_sha256,
            format!("{:x}", Sha256::digest(&local))
        );
        assert_eq!(fetched.source_bytes, local.len() as u64);
        // A branch without flake.lock fails.
        let unlocked = format!("git+file://{}?ref=unlocked", path.display());
        assert!(
            fetch(&unlocked, &out.path().join("u.tar.zst"), true)
                .await
                .is_err()
        );
        Ok(())
    }
}
