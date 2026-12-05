use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::IsTerminal as _,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{io::AsyncWriteExt as _, process::Command};
use uuid::Uuid;

use super::{CacheCredential, LocalFlake, client, https_url, path};
use crate::ApiClient;

pub(super) const PUBLIC_KEY: &str =
    "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

/// What `nix flake metadata --json` answers: the source's store path, its
/// commit and the locked URL.
#[derive(Deserialize)]
pub(super) struct Flake {
    pub path: PathBuf,
    pub revision: Option<String>,
    pub url: String,
    pub locked: LockedInput,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct LockedInput {
    #[serde(rename = "type")]
    pub kind: String,
    pub rev: Option<String>,
    pub nar_hash: Option<String>,
    pub rev_count: Option<u64>,
    /// The flake's folder in its repository (`?dir=`), when not its root.
    #[serde(default)]
    pub dir: Option<String>,
}

/// What `nix flake prefetch --json` answers that is read: where it put the
/// source.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Prefetched {
    pub store_path: PathBuf,
}

/// The flake's directory in `root`, a source's store path: `dir` in it
/// (`None` or empty: the root itself), which must stay inside it and hold
/// `flake.nix` and `flake.lock`.
pub(super) fn flake_directory(root: &Path, dir: Option<&str>) -> Result<PathBuf> {
    let root = root
        .canonicalize()
        .context("the flake's source is not in the Nix store")?;
    let directory = match dir.filter(|dir| !dir.is_empty()) {
        Some(dir) => {
            let dir = Path::new(dir);
            ensure!(
                dir.is_relative(),
                "the flake's directory leaves the repository"
            );
            root.join(dir)
        }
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
    Ok(canonical)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PathInfo {
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: BTreeSet<String>,
}

pub(super) struct Build {
    pub source: PathBuf,
    pub revision: Option<String>,
    pub root: String,
    pub closure: BTreeMap<String, PathInfo>,
    _roots: tempfile::TempDir,
}

pub(super) fn nix() -> Command {
    let mut command = Command::new("nix");
    command.args(["--extra-experimental-features", "nix-command flakes"]);
    command.kill_on_drop(true);
    command
}

/// Run `command` with its stderr passed through (Nix's progress and its
/// errors) and its stdout returned. Not `output()`: tokio's pipes both
/// streams whatever was set, and Nix's messages were lost.
pub(super) async fn run(command: &mut Command, operation: &str) -> Result<Vec<u8>> {
    let output = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("start {operation}"))?
        .wait_with_output()
        .await
        .with_context(|| format!("run {operation}"))?;
    ensure!(
        output.status.success(),
        "{operation} failed ({})",
        output.status
    );
    Ok(output.stdout)
}

pub(super) fn store_basename(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/nix/store/")?;
    let (hash, suffix) = name.split_at_checked(32)?;
    let suffix = suffix.strip_prefix('-')?;
    (path.len() <= 255
        && !suffix.is_empty()
        && hash
            .bytes()
            .all(|byte| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&byte))
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+._?=-".contains(&byte)))
    .then_some(name)
}

/// A flake resolved and pinned locally: its source snapshot in the store
/// (kept alive by a root), its Git revision and the reference Nix builds.
pub(super) struct Locked {
    pub source: PathBuf,
    pub revision: Option<String>,
    reference: String,
    roots: tempfile::TempDir,
}

/// The flags every evaluation of a locked flake runs with. Without
/// `--no-write-lock-file`: with it, Nix only warns about an input missing
/// from flake.lock and resolves it anew, unrecorded. A complete lock file
/// is never written.
const LOCK_FLAGS: [&str; 2] = ["--no-update-lock-file", "--no-use-registries"];

/// What a local flake needs and Nix is not there.
pub(super) const NO_NIX: &str = "Nix was not found: a local flake needs it (also --local); --flake-ref builds a hosted flake without it";

/// Fail with [`NO_NIX`] when `program` (Nix) cannot be started.
pub(super) async fn ensure_nix(program: &str) -> Result<()> {
    match Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
    {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(NO_NIX),
        _ => Ok(()),
    }
}

/// Whether `name` is a configuration name `ghost` takes.
pub(super) fn valid_name(name: &str) -> bool {
    (1..=200).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

/// Lock `input`'s flake and name its configuration: the one named, else
/// its only one (printed).
pub(super) async fn resolve(input: &LocalFlake) -> Result<(Locked, String)> {
    if let Some(name) = &input.configuration {
        ensure!(valid_name(name), "invalid NixOS configuration name");
    }
    let locked = lock(&input.directory).await?;
    let name = if let Some(name) = &input.configuration {
        name.clone()
    } else {
        let output = run(
            nix()
                .args(["eval", "--json"])
                .args(LOCK_FLAGS)
                .arg(format!("{}#nixosConfigurations", locked.reference))
                .args(["--apply", "builtins.attrNames"]),
            "nix eval",
        )
        .await?;
        let names: Vec<String> =
            serde_json::from_slice(&output).context("read the flake's configurations")?;
        let name = pick(names)?;
        eprintln!("Configuration {name}");
        name
    };
    Ok((locked, name))
}

/// A flake's only configuration; none or several are refused, listed.
pub(super) fn pick(names: Vec<String>) -> Result<String> {
    match <[String; 1]>::try_from(names) {
        Ok([name]) => {
            ensure!(
                valid_name(&name),
                "invalid NixOS configuration name {name:?}"
            );
            Ok(name)
        }
        Err(names) if names.is_empty() => {
            anyhow::bail!(
                "the flake has no nixosConfigurations; name one with #NAME or --configuration"
            )
        }
        Err(names) => anyhow::bail!(
            "the flake has configurations {}; name one with #NAME or --configuration",
            names.join(", ")
        ),
    }
}

/// Resolve and pin the flake in `directory` without building it, for a
/// remote build as for a local one.
pub(super) async fn lock(directory: &Path) -> Result<Locked> {
    ensure_nix("nix").await?;
    let directory = directory
        .canonicalize()
        .context("open the local flake directory")?;
    ensure!(
        directory.join("flake.lock").is_file() && directory.join("flake.nix").is_file(),
        "the flake directory needs flake.nix and flake.lock"
    );
    let lock = LOCK_FLAGS;
    let metadata = flake_metadata(&directory, ".", &lock).await?;
    let source = metadata
        .path
        .to_str()
        .context("non-UTF-8 Nix flake store path")?;
    ensure!(
        store_basename(source).is_some(),
        "the locked flake snapshot has no valid store path"
    );
    let dir = metadata.locked.dir.as_deref().filter(|dir| !dir.is_empty());
    // Checked before anything is copied to the store.
    let reference = if metadata.locked.kind == "git" {
        let url = reqwest::Url::parse(&metadata.url).context("read the resolved Git flake URL")?;
        let revision = metadata.locked.rev.as_deref();
        ensure!(
            revision.is_some()
                && revision == metadata.revision.as_deref()
                && url.scheme().starts_with("git+")
                && url
                    .query_pairs()
                    .any(|(key, value)| key == "rev" && Some(value.as_ref()) == revision)
                && metadata.locked.nar_hash.is_some(),
            "the Git flake is not pinned to a reproducible commit; commit its changes and try again"
        );
        let locked = flake_metadata(&directory, &metadata.url, &lock).await?;
        ensure!(
            locked.path == metadata.path && locked.locked == metadata.locked,
            "the pinned Git revision resolves to different source; commit the flake and try again"
        );
        metadata.url.clone()
    } else {
        // Only a Git flake sits in a folder of its source.
        ensure!(
            dir.is_none(),
            "the flake's directory is not the root of its source"
        );
        format!("path:{source}")
    };
    // Nix 2.36 reads a flake lazily: `flake metadata` names the source's
    // store path without copying a Git source there. `flake prefetch`
    // copies it, from the locked reference.
    let prefetched = run(
        nix()
            .args(["flake", "prefetch", "--json", "--no-use-registries"])
            .current_dir(&directory)
            .arg("--")
            .arg(&reference),
        "nix flake prefetch",
    )
    .await?;
    let prefetched: Prefetched =
        serde_json::from_slice(&prefetched).context("read Nix flake prefetch")?;
    ensure!(
        prefetched.store_path == metadata.path,
        "Nix prefetched another source than the one it locked"
    );
    let roots = tempfile::Builder::new()
        .prefix("ghost-nixos-roots-")
        .tempdir()?;
    let mut add_source_root = Command::new("nix-store");
    add_source_root
        .kill_on_drop(true)
        .args(["--realise", "--add-root"])
        .arg(roots.path().join("source"))
        .args(["--indirect", source]);
    run(&mut add_source_root, "protect the locked flake source").await?;
    // A flake in a folder of its repository: only that folder is its
    // source here (what a remote build uploads).
    let source = flake_directory(&metadata.path, dir)?;
    Ok(Locked {
        source,
        revision: metadata.revision,
        reference,
        roots,
    })
}

/// `nix build` without a terminal prints no build output unless asked:
/// on a builder or in CI, each derivation's output, prefixed with its
/// name. A terminal keeps Nix's progress bar.
fn build_logs(command: &mut Command) -> &mut Command {
    if !std::io::stderr().is_terminal() {
        command.arg("--print-build-logs");
    }
    command
}

/// Build `locked`'s configuration `name` on this machine.
pub(super) async fn local(locked: Locked, name: &str) -> Result<Build> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "local NixOS builds require x86-64 Linux"
    );
    ensure!(valid_name(name), "invalid NixOS configuration name");
    let Locked {
        source,
        revision,
        reference,
        roots,
    } = locked;
    let lock = LOCK_FLAGS;
    let installable =
        format!("{reference}#nixosConfigurations.\"{name}\".config.system.build.toplevel");
    let mut command = nix();
    command.arg("build");
    let root = run(
        build_logs(&mut command)
            .args([
                "--print-out-paths",
                "--option",
                "system",
                "x86_64-linux",
                "--option",
                "builders",
                "",
            ])
            .arg("--out-link")
            .arg(roots.path().join("candidate"))
            .args(lock)
            .arg(installable),
        "nix build",
    )
    .await?;
    let root = String::from_utf8(root)?.trim().to_owned();
    ensure!(
        store_basename(&root).is_some()
            && Path::new(&root)
                .join("bin/switch-to-configuration")
                .is_file(),
        "Nix did not build one system closure"
    );
    let closure = closure(&root).await?;
    Ok(Build {
        source,
        revision,
        root,
        closure,
        _roots: roots,
    })
}

/// Build `locked`'s flake output `attribute` on this machine for the
/// public cache (item 349a): every default output and their closure,
/// substituting from `substituters` alone; the first output is the root.
pub(super) async fn output(
    locked: Locked,
    attribute: &str,
    substituters: &[String],
) -> Result<Build> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "local Nix builds require x86-64 Linux"
    );
    let Locked {
        source,
        revision,
        reference,
        roots,
    } = locked;
    let mut command = nix();
    command.arg("build");
    build_logs(&mut command).args([
        "--print-out-paths",
        "--option",
        "system",
        "x86_64-linux",
        "--option",
        "builders",
        "",
        "--option",
        "substituters",
    ]);
    command
        .arg(substituters.join(" "))
        .arg("--out-link")
        .arg(roots.path().join("candidate"))
        .args(LOCK_FLAGS)
        .arg(format!("{reference}#{attribute}"));
    let printed = run(&mut command, "nix build").await?;
    let outputs: Vec<String> = String::from_utf8(printed)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    ensure!(
        !outputs.is_empty() && outputs.iter().all(|path| store_basename(path).is_some()),
        "Nix did not build the output"
    );
    let closure = closure_of(&outputs).await?;
    Ok(Build {
        source,
        revision,
        root: outputs[0].clone(),
        closure,
        _roots: roots,
    })
}

pub(super) async fn flake_metadata(
    directory: &Path,
    reference: &str,
    lock: &[&str],
) -> Result<Flake> {
    let output = run(
        nix()
            .args(["flake", "metadata", "--json"])
            .args(lock)
            .current_dir(directory)
            .arg(reference),
        "nix flake metadata",
    )
    .await?;
    serde_json::from_slice(&output).context("read Nix flake metadata")
}

async fn closure(root: &str) -> Result<BTreeMap<String, PathInfo>> {
    closure_of(&[root.to_owned()]).await
}

/// The closure of `roots`, each of them in it.
async fn closure_of(roots: &[String]) -> Result<BTreeMap<String, PathInfo>> {
    ensure!(
        roots.iter().all(|root| store_basename(root).is_some()),
        "invalid store path"
    );
    let bytes = path_info(roots).await?;
    let paths: BTreeMap<String, PathInfo> =
        serde_json::from_slice(&bytes).context("read Nix closure metadata")?;
    ensure!(
        roots.iter().all(|root| paths.contains_key(root))
            && paths.len() <= 100_000
            && paths.iter().all(|(path, info)| {
                store_basename(path).is_some()
                    && info
                        .references
                        .iter()
                        .all(|reference| paths.contains_key(reference))
            }),
        "invalid or oversized Nix closure"
    );
    Ok(paths)
}

/// `nix path-info --recursive --json` of `roots`, keyed by full store
/// path. Nix 2.35 warns about `--json` without `--json-format 1`, a flag
/// older releases refuse: those are asked again without it.
async fn path_info(roots: &[String]) -> Result<Vec<u8>> {
    let mut error = String::new();
    for with_format in [true, false] {
        let mut command = nix();
        command.args(["path-info", "--recursive", "--json"]);
        if with_format {
            command.args(["--json-format", "1"]);
        }
        let output = command
            .arg("--")
            .args(roots)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("start nix path-info")?
            .wait_with_output()
            .await
            .context("run nix path-info")?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        String::from_utf8_lossy(&output.stderr)
            .trim()
            .clone_into(&mut error);
        if !(with_format && error.contains("--json-format")) {
            break;
        }
    }
    anyhow::bail!("nix path-info failed: {error}")
}

pub(super) async fn diff(
    api: &ApiClient,
    instance: Uuid,
    prior: Option<&str>,
    candidate: &Build,
) -> Result<Value> {
    let candidate_paths: BTreeSet<_> = candidate.closure.keys().collect();
    let Some(prior) = prior else {
        return Ok(
            json!({"candidate_root":candidate.root, "active_root":null, "candidate_packages":candidate_paths, "candidate_service_units":units(&candidate.root)?.keys().collect::<Vec<_>>()}),
        );
    };
    ensure!(
        store_basename(prior).is_some(),
        "invalid active system store path"
    );
    if !Path::new(prior).exists() {
        fetch_previous(api, instance, prior).await?;
    }
    let previous = closure(prior).await?;
    let prior_paths: BTreeSet<_> = previous.keys().collect();
    let old_units = units(prior)?;
    let new_units = units(&candidate.root)?;
    let changed_units: BTreeSet<_> = old_units
        .keys()
        .chain(new_units.keys())
        .filter(|unit| old_units.get(*unit) != new_units.get(*unit))
        .collect();
    Ok(json!({"candidate_root":candidate.root, "active_root":prior,
        "added_packages":candidate_paths.difference(&prior_paths).collect::<Vec<_>>(),
        "removed_packages":prior_paths.difference(&candidate_paths).collect::<Vec<_>>(),
        "changed_service_units":changed_units,
    }))
}

fn units(root: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut result = BTreeMap::new();
    for entry in fs::read_dir(Path::new(root).join("etc/systemd/system"))
        .context("read system service units")?
    {
        let entry = entry?;
        if entry.path().extension() == Some(OsStr::new("service")) {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid systemd service name"))?;
            let contents =
                fs::read(entry.path()).with_context(|| format!("read systemd unit {name}"))?;
            result.insert(name, contents);
        }
    }
    Ok(result)
}

async fn fetch_previous(api: &ApiClient, instance: Uuid, root: &str) -> Result<()> {
    let value = api
        .app("nix", "GET", &path(instance, "cache"), None, None)
        .await?;
    let documents: CacheCredential =
        serde_json::from_value(value).context("invalid Nix cache credential")?;
    let url = https_url(&documents.url)?;
    let key_url = https_url(&documents.public_key_url)?;
    ensure!(
        url.origin() == key_url.origin()
            && key_url.path() == format!("{}/ghostrack-cache-key", url.path()),
        "Nix cache public key URL is outside the cache"
    );
    ensure!(
        documents.login == "ghost-cache"
            && documents
                .password
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)),
        "invalid Nix cache login"
    );
    let response = client()?
        .get(key_url)
        .basic_auth(&documents.login, Some(documents.password.as_str()))
        .timeout(Duration::from_secs(15))
        .send()
        .await?
        .error_for_status()?;
    ensure!(
        response
            .content_length()
            .is_some_and(|length| length <= 128),
        "invalid Nix cache public key size"
    );
    let public_key = response.text().await?;
    ensure!(
        public_key.starts_with("ghostrack-")
            && public_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-:/+=".contains(&byte)),
        "invalid Nix cache public key"
    );
    let file = tempfile::NamedTempFile::new()?;
    let mut netrc = tokio::fs::File::from_std(file.reopen()?);
    netrc
        .write_all(
            format!(
                "machine {} login {} password {}\n",
                url.host_str().context("missing cache host")?,
                documents.login,
                documents.password.as_str()
            )
            .as_bytes(),
        )
        .await?;
    netrc.flush().await?;
    let status = nix()
        .args([
            "copy",
            "--from",
            url.as_str(),
            "--option",
            "require-sigs",
            "true",
            "--option",
            "substituters",
            "",
            "--option",
            "netrc-file",
        ])
        .arg(file.path())
        .args([
            "--option",
            "trusted-public-keys",
            &format!("{public_key} {PUBLIC_KEY}"),
            "--",
            root,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await?;
    ensure!(
        status.success(),
        "could not copy the active system from its signed cache"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flake_s_only_configuration_is_picked() {
        assert_eq!(pick(vec!["web".into()]).unwrap(), "web");
        let two = pick(vec!["web".into(), "db".into()]).unwrap_err();
        assert_eq!(
            two.to_string(),
            "the flake has configurations web, db; name one with #NAME or --configuration"
        );
        let none = pick(Vec::new()).unwrap_err();
        assert!(
            none.to_string().contains("no nixosConfigurations"),
            "{none}"
        );
        assert!(pick(vec!["a.b".into()]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_flake_directory_never_leaves_its_source() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for directory in [root.path().join("app"), outside.path().to_owned()] {
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("flake.nix"), "{}").unwrap();
            fs::write(directory.join("flake.lock"), "{}").unwrap();
        }
        symlink(outside.path(), root.path().join("link")).unwrap();
        symlink("../..", root.path().join("app/up")).unwrap();
        let app = flake_directory(root.path(), Some("app")).unwrap();
        assert_eq!(app, root.path().canonicalize().unwrap().join("app"));
        for dir in [
            "link",
            "app/up",
            "..",
            "app/../..",
            outside.path().to_str().unwrap(),
        ] {
            let error = flake_directory(root.path(), Some(dir)).unwrap_err();
            assert_eq!(
                error.to_string(),
                "the flake's directory leaves the repository",
                "{dir}"
            );
        }
        let error = flake_directory(root.path(), Some("missing")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the flake's directory is not in the repository"
        );
        // The root itself, as without `?dir=`, has no lock file here.
        for dir in [None, Some("")] {
            let error = flake_directory(root.path(), dir).unwrap_err();
            assert!(error.to_string().contains("commit flake.lock"), "{error}");
        }
    }

    #[tokio::test]
    async fn without_nix_a_local_flake_fails_with_one_line() {
        let error = ensure_nix("ghost-test-no-such-nix").await.unwrap_err();
        assert_eq!(error.to_string(), NO_NIX);
        assert!(!NO_NIX.contains('\n'));
        assert!(NO_NIX.contains("--flake-ref") && NO_NIX.contains("--local"));
    }
}

/// A Git command in a fixture repository, and the smallest flake.
#[cfg(all(test, unix))]
pub(super) mod fixtures {
    use std::path::Path;

    use anyhow::Result;
    use tokio::process::Command;

    pub const FLAKE: &str = r#"{
  outputs = { self }: { nixosConfigurations = { }; };
}
"#;
    pub const LOCK: &str = r#"{"nodes":{"root":{}},"root":"root","version":7}
"#;

    pub async fn git(directory: &Path, args: &[&str]) -> Result<String> {
        let output = super::run(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=fixture",
                    "-c",
                    "user.email=fixture@example.org",
                ])
                .args(args)
                // Never the repository of a hook that runs the tests.
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .current_dir(directory),
            "git",
        )
        .await?;
        Ok(String::from_utf8(output)?.trim().to_owned())
    }
}

/// [`lock`] with Nix (Nix 2.36.0, the version CI installs) and Git.
#[cfg(all(test, unix))]
mod native_tests {
    use super::{
        fixtures::{FLAKE, LOCK, git},
        *,
    };
    use crate::nixos::archive::{export_source, tests::listed};

    /// The paths in the source archive a remote build uploads for `locked`.
    async fn uploaded(locked: &Locked) -> Result<Vec<String>> {
        let out = tempfile::tempdir()?;
        let archive = out.path().join("source.tar.zst");
        export_source(&archive, &locked.source).await?;
        Ok(listed(&archive)
            .into_iter()
            .map(|(path, ..)| path)
            .collect())
    }

    /// A Git repository with `files` committed.
    async fn repository(files: &[(&str, &str)]) -> Result<tempfile::TempDir> {
        let repository = tempfile::tempdir()?;
        let path = repository.path();
        git(path, &["init", "--quiet", "--initial-branch=main"]).await?;
        for (name, contents) in files {
            let file = path.join(name);
            fs::create_dir_all(file.parent().unwrap())?;
            fs::write(file, contents)?;
            git(path, &["add", name]).await?;
        }
        git(path, &["commit", "--quiet", "-m", "flake"]).await?;
        Ok(repository)
    }

    fn in_store(locked: &Locked) -> bool {
        locked.source.starts_with("/nix/store") && locked.source.join("flake.lock").is_file()
    }

    #[tokio::test]
    async fn a_committed_git_flake_is_copied_to_the_store_and_packed() -> Result<()> {
        let repository = repository(&[
            ("flake.nix", FLAKE),
            ("flake.lock", LOCK),
            ("README", "readme"),
        ])
        .await?;
        let head = git(repository.path(), &["rev-parse", "HEAD"]).await?;
        let locked = lock(repository.path()).await?;
        assert!(in_store(&locked), "{}", locked.source.display());
        assert_eq!(locked.revision.as_deref(), Some(head.as_str()));
        assert!(locked.reference.starts_with("git+file://"));
        assert!(locked.reference.contains(&head), "{}", locked.reference);
        let mut paths = uploaded(&locked).await?;
        paths.sort();
        assert_eq!(paths, ["README", "flake.lock", "flake.nix"]);
        Ok(())
    }

    #[tokio::test]
    async fn a_git_flake_with_an_uncommitted_change_is_refused() -> Result<()> {
        let repository = repository(&[
            ("flake.nix", FLAKE),
            ("flake.lock", LOCK),
            ("README", "readme"),
        ])
        .await?;
        fs::write(repository.path().join("README"), "edited")?;
        let error = lock(repository.path())
            .await
            .err()
            .context("an uncommitted change was accepted")?;
        assert!(
            error.to_string().contains("commit its changes"),
            "{error:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_plain_directory_flake_is_copied_to_the_store_and_packed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fs::write(directory.path().join("flake.nix"), FLAKE)?;
        fs::write(directory.path().join("flake.lock"), LOCK)?;
        let locked = lock(directory.path()).await?;
        assert!(in_store(&locked), "{}", locked.source.display());
        assert_eq!(locked.revision, None);
        assert!(locked.reference.starts_with("path:/nix/store/"));
        assert_eq!(uploaded(&locked).await?, ["flake.lock", "flake.nix"]);
        Ok(())
    }

    #[tokio::test]
    async fn a_flake_in_a_folder_of_its_repository_uploads_only_that_folder() -> Result<()> {
        let repository = repository(&[
            ("README", "the repository's"),
            ("app/flake.nix", FLAKE),
            ("app/flake.lock", LOCK),
            ("app/host.nix", "{ }"),
        ])
        .await?;
        let locked = lock(&repository.path().join("app")).await?;
        assert!(in_store(&locked), "{}", locked.source.display());
        assert!(locked.source.ends_with("app"));
        // `--local` builds the folder Nix locked.
        assert!(locked.reference.contains("dir=app"), "{}", locked.reference);
        assert_eq!(
            uploaded(&locked).await?,
            ["flake.lock", "flake.nix", "host.nix"]
        );
        Ok(())
    }
}
