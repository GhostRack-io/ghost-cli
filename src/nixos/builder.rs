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
    /// Export a locked flake from a verified native Radicle bundle.
    FetchRadicle {
        /// Path to the verified Git bundle.
        #[arg(long)]
        bundle: PathBuf,
        /// Exact commit to export.
        #[arg(long)]
        commit: String,
        /// Flake subdirectory within the repository.
        #[arg(long)]
        dir: Option<String>,
        /// Backend-issued identifier for the pinned Radicle source.
        #[arg(long)]
        provenance: String,
        /// Where to write the source archive.
        #[arg(long)]
        out: PathBuf,
    },
    /// Build a source archive's NixOS configuration, or one flake output
    /// for the public cache, and pack its generation.
    Build {
        /// The flake source as `tar.zst`, as `ghost nixos deploy` exports it.
        #[arg(long)]
        source: PathBuf,
        /// Name under nixosConfigurations.
        #[arg(
            long,
            required_unless_present = "attribute",
            conflicts_with = "attribute"
        )]
        configuration: Option<String>,
        /// A public build's output (item 349a), such as
        /// packages.x86_64-linux.NAME: all its default outputs and their
        /// closure; the first output is the generation's root.
        #[arg(long)]
        attribute: Option<String>,
        /// The only binary caches the build substitutes from, by URL.
        #[arg(long = "substituter", conflicts_with = "configuration")]
        substituters: Vec<String>,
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
        /// Done once the location holds the generation, before it publishes.
        #[arg(long)]
        accepted: bool,
    },
}

pub(crate) async fn execute(command: &BuilderCommand) -> Result<Value> {
    match command {
        BuilderCommand::Fetch { flake_ref, out } => {
            Ok(serde_json::to_value(fetch(flake_ref, out, false).await?)?)
        }
        BuilderCommand::FetchRadicle {
            bundle,
            commit,
            dir,
            provenance,
            out,
        } => Ok(serde_json::to_value(
            fetch_radicle(bundle, commit, dir.as_deref(), provenance, out).await?,
        )?),
        BuilderCommand::Build {
            source,
            configuration,
            attribute,
            substituters,
            out,
        } => {
            let target = match (configuration, attribute) {
                (Some(name), None) => Target::Configuration(name),
                (None, Some(attribute)) => Target::Attribute(attribute, substituters),
                _ => anyhow::bail!("name --configuration or --attribute"),
            };
            build_source(source, target, out).await
        }
        BuilderCommand::Send {
            archive,
            grant_file,
            accepted,
        } => send(archive, grant_file, *accepted).await,
    }
}

/// What `build` builds: a NixOS configuration, or a public build's output
/// with the only substituters it may use.
enum Target<'a> {
    Configuration(&'a str),
    Attribute(&'a str, &'a [String]),
}

async fn build_source(source: &Path, target: Target<'_>, out: &Path) -> Result<Value> {
    // Checked before the source is unpacked.
    if let Target::Attribute(attribute, substituters) = target {
        ensure!(
            flake_ref::public_output(attribute),
            "the attribute is not an output a public build takes"
        );
        ensure!(
            substituters
                .iter()
                .all(|url| url.starts_with("https://") && !url.contains(char::is_whitespace)),
            "a substituter is an https:// URL"
        );
    }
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
    let candidate = match target {
        Target::Configuration(configuration) => build::local(locked, configuration).await?,
        Target::Attribute(attribute, substituters) => {
            build::output(locked, attribute, substituters).await?
        }
    };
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
    fetch_with_dir(reference, out, allow_local, None).await
}

async fn fetch_with_dir(
    reference: &str,
    out: &Path,
    allow_local: bool,
    local_dir: Option<&str>,
) -> Result<Fetched> {
    let checked = if allow_local && reference.starts_with("git+file:") {
        None
    } else {
        Some(flake_ref::check(reference).map_err(|error| anyhow::anyhow!(error))?)
    };
    let scratch = tempfile::Builder::new()
        .prefix("ghost-nixos-fetch-")
        .tempdir()?;
    // A GitHub branch is resolved by Git, not by Nix: Nix asks GitHub's REST
    // API, which allows 60 requests an hour per address without a token,
    // shared by the builders behind one gateway. A commit's archive is not
    // counted against that limit.
    let (reference, wanted) = match GithubBranch::parse(reference).filter(|_| checked.is_some()) {
        Some(branch) => {
            let commit = remote_commit(&branch.url(), branch.git_ref, scratch.path()).await?;
            (branch.at(&commit), Some(commit))
        }
        None => (
            reference.to_owned(),
            checked.as_ref().and_then(|checked| checked.commit.clone()),
        ),
    };
    let output = build::run(
        without_credentials(
            build::nix()
                .args(["flake", "metadata", "--json", "--refresh"])
                // Without `--no-write-lock-file`: with it, Nix only warns
                // about an input missing from flake.lock and resolves it
                // anew. A hosted flake's lock file is never written.
                .args(["--no-update-lock-file", "--no-use-registries"])
                // No credentials from Nix either.
                .args(["--option", "access-tokens", ""])
                .args(["--option", "netrc-file", "/dev/null"])
                .current_dir(scratch.path())
                .arg("--")
                .arg(&reference),
        ),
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
    if let Some(wanted) = wanted {
        ensure!(wanted == commit, "Nix fetched {commit}, not {wanted}");
    }
    let root = metadata
        .path
        .to_str()
        .and_then(build::store_basename)
        .map(|_| metadata.path.clone())
        .context("the fetched flake has no valid store path")?;
    // Nix 2.36 reads a fetched flake lazily: `flake metadata` names the
    // source's store path without copying the source there, and
    // `nix-store --realise` then has nothing to protect. `flake prefetch`
    // copies it, under the same options and at the commit fetched above.
    let prefetched = build::run(
        without_credentials(
            build::nix()
                .args(["flake", "prefetch", "--json", "--no-use-registries"])
                .args(["--option", "access-tokens", ""])
                .args(["--option", "netrc-file", "/dev/null"])
                .current_dir(scratch.path())
                .arg("--")
                .arg(&reference),
        ),
        "nix flake prefetch",
    )
    .await?;
    let prefetched: build::Prefetched =
        serde_json::from_slice(&prefetched).context("read Nix flake prefetch")?;
    ensure!(
        prefetched.store_path == metadata.path,
        "Nix prefetched another source than the one it locked"
    );
    // Kept from garbage collection while it is exported.
    let mut add_root = Command::new("nix-store");
    add_root
        .kill_on_drop(true)
        .args(["--realise", "--add-root"])
        .arg(scratch.path().join("source"))
        .arg("--indirect")
        .arg(&root);
    build::run(&mut add_root, "protect the fetched flake source").await?;
    let canonical = build::flake_directory(
        &root,
        checked
            .as_ref()
            .and_then(|checked| checked.dir.as_deref())
            .or(local_dir),
    )?;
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

async fn fetch_radicle(
    bundle: &Path,
    commit: &str,
    dir: Option<&str>,
    provenance: &str,
    out: &Path,
) -> Result<Fetched> {
    ensure!(flake_ref::is_commit(commit), "invalid Radicle commit");
    ensure!(
        provenance.starts_with("rad:")
            && provenance.len() <= 2048
            && provenance.bytes().all(|byte| byte.is_ascii_graphic()),
        "invalid Radicle source reference"
    );
    if let Some(dir) = dir {
        flake_ref::check(&format!("github:source/repo?dir={dir}"))?;
    }
    let scratch = tempfile::Builder::new()
        .prefix("ghost-radicle-flake-")
        .tempdir()?;
    let work = scratch.path().join("source");
    let bundle = bundle
        .canonicalize()
        .context("open the verified Radicle bundle")?;
    ensure!(
        within_limit(bundle.metadata()?.len()),
        "the Radicle bundle exceeds 64 MiB"
    );
    let mut clone = Command::new("git");
    clone
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .kill_on_drop(true)
        .current_dir(scratch.path())
        .args([
            "clone",
            "--quiet",
            "--no-local",
            "--single-branch",
            "--branch",
            "ci",
            "--",
        ])
        .arg(bundle)
        .arg(&work);
    build::run(without_credentials(&mut clone), "unpack Radicle bundle").await?;
    let mut url = reqwest::Url::from_file_path(&work)
        .map_err(|()| anyhow::anyhow!("invalid builder scratch path"))?;
    let reference = radicle_flake_url(&mut url, commit, dir);
    let mut output = fetch_with_dir(&reference, out, true, dir).await?;
    ensure!(
        output.commit == commit,
        "the Radicle bundle resolved another commit"
    );
    provenance.clone_into(&mut output.source_ref);
    Ok(output)
}

fn radicle_flake_url(url: &mut reqwest::Url, commit: &str, dir: Option<&str>) -> String {
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("ref", "refs/heads/ci")
            .append_pair("rev", commit);
        if let Some(dir) = dir {
            query.append_pair("dir", dir);
        }
    }
    format!("git+{url}")
}

/// Whether an exported source of `length` bytes is one a build takes.
fn within_limit(length: u64) -> bool {
    (1..=MAXIMUM_SOURCE).contains(&length)
}

/// `command` with no Git credentials: no prompt, no helper from Git's
/// system or global configuration.
fn without_credentials(command: &mut Command) -> &mut Command {
    command
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("SSH_ASKPASS", "")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_CONFIG_PARAMETERS")
}

/// A checked `github:OWNER/REPO[/REF][?dir=…]` reference that names no
/// commit.
#[derive(Debug, PartialEq, Eq)]
struct GithubBranch<'a> {
    /// `OWNER/REPO`.
    repository: &'a str,
    /// `REF`; `None` for the default branch.
    git_ref: Option<&'a str>,
    query: Option<&'a str>,
}

impl GithubBranch<'_> {
    fn parse(reference: &str) -> Option<GithubBranch<'_>> {
        let rest = reference.strip_prefix("github:")?;
        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };
        let (repository, git_ref) = match path.match_indices('/').nth(1) {
            Some((at, _)) => (&path[..at], Some(&path[at + 1..])),
            None => (path, None),
        };
        if git_ref.is_some_and(flake_ref::is_commit) {
            return None;
        }
        Some(GithubBranch {
            repository,
            git_ref: git_ref.filter(|name| *name != "HEAD"),
            query,
        })
    }

    fn url(&self) -> String {
        format!("https://github.com/{}", self.repository)
    }

    /// The same reference at `commit`.
    fn at(&self, commit: &str) -> String {
        match self.query {
            Some(query) => format!("github:{}/{commit}?{query}", self.repository),
            None => format!("github:{}/{commit}", self.repository),
        }
    }
}

/// The commit `git_ref` names in the repository at `url`, as Git lists it:
/// the branch, else the tag; the default branch without one.
async fn remote_commit(url: &str, git_ref: Option<&str>, scratch: &Path) -> Result<String> {
    let wanted = wanted_refs(git_ref);
    let mut command = Command::new("git");
    command
        .kill_on_drop(true)
        .current_dir(scratch)
        .args(["ls-remote", "--"])
        .arg(url)
        .args(&wanted);
    let listing = build::run(without_credentials(&mut command), "git ls-remote")
        .await
        .with_context(|| format!("{url} is not a public Git repository, or was not reached"))?;
    listed_commit(&String::from_utf8_lossy(&listing), &wanted).with_context(|| match git_ref {
        Some(name) => format!("{url} has no branch or tag {name}"),
        None => format!("{url} has no default branch"),
    })
}

/// The refs `git ls-remote` is asked for, in the order they are taken: an
/// annotated tag's commit is listed as `refs/tags/NAME^{}`.
fn wanted_refs(git_ref: Option<&str>) -> Vec<String> {
    match git_ref {
        None => vec!["HEAD".to_owned()],
        Some(name) => vec![
            format!("refs/heads/{name}"),
            format!("refs/tags/{name}^{{}}"),
            format!("refs/tags/{name}"),
        ],
    }
}

/// The commit of the first of `wanted` that `listing`, `git ls-remote`'s
/// output, names.
fn listed_commit(listing: &str, wanted: &[String]) -> Option<String> {
    let listed: Vec<(&str, &str)> = listing
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .collect();
    wanted
        .iter()
        .find_map(|name| listed.iter().find(|(_, listed)| listed == name))
        .map(|(commit, _)| (*commit).to_owned())
        .filter(|commit| flake_ref::is_commit(commit))
}

async fn send(directory: &Path, grant_file: &Path, accepted: bool) -> Result<Value> {
    let grant: Grant = serde_json::from_slice(
        &tokio::fs::read(grant_file)
            .await
            .context("read the upload grant")?,
    )
    .context("invalid Nix upload grant")?;
    let archive = Archive::open(directory)?;
    let (generation, held) = archive.send_with(&client()?, &grant, accepted).await?;
    let root_path = archive.figures().root_path;
    Ok(if held {
        json!({"generation_id": generation, "root_path": root_path, "state": "accepted"})
    } else {
        json!({"generation_id": generation, "root_path": root_path})
    })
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
    fn send_takes_accepted_as_the_runner_calls_it() {
        for (extra, wanted) in [(None, false), (Some("--accepted"), true)] {
            let mut args = vec![
                "builder",
                "send",
                "--archive",
                "/home/ci/builds/b/out",
                "--grant-file",
                "/home/ci/builds/b/grant.json",
            ];
            args.extend(extra);
            let parsed = Probe::try_parse_from(args).unwrap();
            assert!(matches!(
                parsed.command,
                BuilderCommand::Send { accepted, .. } if accepted == wanted
            ));
        }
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
            BuilderCommand::Build { configuration: Some(ref configuration), .. }
                if configuration == "web"
        ));
        // A public build's output, with its only substituter.
        let parsed = Probe::try_parse_from([
            "builder",
            "build",
            "--source",
            "/home/ci/builds/b/source.tar.zst",
            "--attribute",
            "packages.x86_64-linux.hello",
            "--substituter",
            "https://cache.nixos.org",
            "--out",
            "/home/ci/builds/b/out",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            BuilderCommand::Build { configuration: None, attribute: Some(ref attribute), ref substituters, .. }
                if attribute == "packages.x86_64-linux.hello"
                    && substituters == &["https://cache.nixos.org"]
        ));
        // One of the two, never both or neither.
        for refused in [
            &[
                "--configuration",
                "web",
                "--attribute",
                "packages.x86_64-linux.hello",
            ][..],
            &[],
            &[
                "--configuration",
                "web",
                "--substituter",
                "https://cache.nixos.org",
            ],
        ] {
            let mut args = vec!["builder", "build", "--source", "s", "--out", "o"];
            args.extend_from_slice(refused);
            assert!(Probe::try_parse_from(args).is_err(), "{refused:?}");
        }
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

    #[test]
    fn radicle_flake_metadata_and_prefetch_use_the_pinned_directory() {
        let mut url = reqwest::Url::parse("file:///build/source").unwrap();
        let commit = "1".repeat(40);
        let reference = radicle_flake_url(&mut url, &commit, Some("nixos/config"));
        assert!(reference.starts_with("git+file:///build/source?"));
        assert_eq!(
            url.query_pairs().collect::<Vec<_>>(),
            [
                ("ref".into(), "refs/heads/ci".into()),
                ("rev".into(), commit.into()),
                ("dir".into(), "nixos/config".into()),
            ]
        );
    }

    #[test]
    fn a_github_branch_is_pinned_to_the_commit_git_lists() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let branch = GithubBranch::parse("github:org/repo/main?dir=hosts").unwrap();
        assert_eq!(
            branch,
            GithubBranch {
                repository: "org/repo",
                git_ref: Some("main"),
                query: Some("dir=hosts"),
            }
        );
        assert_eq!(branch.url(), "https://github.com/org/repo");
        assert_eq!(
            branch.at(commit),
            format!("github:org/repo/{commit}?dir=hosts")
        );
        for default in ["github:org/repo", "github:org/repo/HEAD"] {
            let branch = GithubBranch::parse(default).unwrap();
            assert_eq!(branch.git_ref, None, "{default}");
            assert_eq!(branch.at(commit), format!("github:org/repo/{commit}"));
        }
        // A commit, or another forge, is left to Nix.
        assert_eq!(
            GithubBranch::parse(&format!("github:org/repo/{commit}")),
            None
        );
        assert_eq!(GithubBranch::parse("gitlab:org/repo/main"), None);
        assert_eq!(
            GithubBranch::parse("git+https://github.com/org/repo?ref=main"),
            None
        );
    }

    #[test]
    fn a_branch_is_taken_before_a_tag_and_a_tag_at_its_commit() {
        let (branch, tag, peeled, light) = (
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(40),
            "d".repeat(40),
        );
        let listing = format!(
            "{tag}\trefs/tags/v1\n{peeled}\trefs/tags/v1^{{}}\n{light}\trefs/tags/v2\n\
             {branch}\trefs/heads/v1\n{branch}\tHEAD\n"
        );
        let commit = |name| listed_commit(&listing, &wanted_refs(name));
        assert_eq!(commit(None), Some(branch.clone()));
        assert_eq!(commit(Some("v1")), Some(branch.clone()));
        assert_eq!(
            listed_commit(
                &listing.replace("refs/heads/v1", "refs/heads/x"),
                &wanted_refs(Some("v1"))
            ),
            Some(peeled)
        );
        assert_eq!(commit(Some("v2")), Some(light));
        assert_eq!(commit(Some("v3")), None);
        // Only a full commit is taken.
        assert_eq!(listed_commit("abc\tHEAD\n", &wanted_refs(None)), None);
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

#[cfg(all(test, unix))]
mod native_tests {
    use super::*;
    use crate::nixos::build::fixtures::{FLAKE, LOCK, git};

    /// A Git repository with a flake on `main`, one without its lock file
    /// on `unlocked`, and one with an input its lock file lacks on
    /// `incomplete`.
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
        git(path, &["checkout", "--quiet", "-b", "incomplete", "main"]).await?;
        // An input Nix can fetch here, so only the lock file fails.
        let incomplete = format!(
            "{{\n  inputs.dep = {{ url = \"git+file://{}?ref=main\"; flake = false; }};\n  \
             outputs = {{ self, ... }}: {{ nixosConfigurations = {{ }}; }};\n}}\n",
            path.display()
        );
        std::fs::write(path.join("flake.nix"), incomplete)?;
        git(path, &["commit", "--quiet", "-am", "an unlocked input"]).await?;
        git(path, &["checkout", "--quiet", "main"]).await?;
        Ok(repository)
    }

    #[tokio::test]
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
        // So does one whose flake.lock lacks an input: Nix refuses it.
        let incomplete = format!("git+file://{}?ref=incomplete", path.display());
        let error = fetch(&incomplete, &out.path().join("i.tar.zst"), true)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("nix flake metadata"),
            "{error:#}"
        );
        // A local or uploaded flake with that lock file fails the same way.
        git(path, &["checkout", "--quiet", "incomplete"]).await?;
        let error = build::lock(path)
            .await
            .err()
            .context("an incomplete lock file was accepted")?;
        assert!(
            error.to_string().contains("nix flake metadata"),
            "{error:#}"
        );
        Ok(())
    }

    /// Needs only Git.
    #[tokio::test]
    async fn git_lists_a_branch_a_tag_and_the_default_branch() -> Result<()> {
        let repository = fixture().await?;
        let path = repository.path();
        git(path, &["tag", "-a", "v1", "-m", "v1", "unlocked"]).await?;
        let scratch = tempfile::tempdir()?;
        let url = format!("file://{}", path.display());
        let commit = |git_ref| remote_commit(&url, git_ref, scratch.path());
        assert_eq!(
            commit(None).await?,
            git(path, &["rev-parse", "main"]).await?
        );
        assert_eq!(
            commit(Some("incomplete")).await?,
            git(path, &["rev-parse", "incomplete"]).await?
        );
        // An annotated tag is its commit, not the tag object.
        assert_eq!(
            commit(Some("v1")).await?,
            git(path, &["rev-parse", "unlocked"]).await?
        );
        let error = commit(Some("missing")).await.unwrap_err();
        assert!(
            error.to_string().contains("has no branch or tag missing"),
            "{error:#}"
        );
        let missing = format!("file://{}/missing", path.display());
        let error = remote_commit(&missing, None, scratch.path())
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("is not a public Git repository"),
            "{error:#}"
        );
        Ok(())
    }
}
