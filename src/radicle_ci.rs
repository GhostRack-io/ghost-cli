//! `ghost radicle-ci builder artifacts`: a Radicle CI run's artifacts on
//! its leased builder (item 360d), hidden from help. The Radicle CI app
//! runs them as root over ghostd once the run's steps succeeded:
//!
//! - `scan` computes each declared artifact's CID: a file is a blob, a
//!   directory a collection by the canonical walk.
//! - `stage` (item 505) runs inside the build's sandbox as the steps' own
//!   user, not as root: it copies the artifacts with their symlinks
//!   followed into a directory of regular files and directories, which
//!   `scan` and `publish` then read.
//! - `publish` uploads each artifact once, with the run's upload grant, to
//!   the artifact node with the lowest round trip that takes it. A node
//!   that is busy or does not answer is tried again after a wait, until
//!   the grant file's deadline.
//!
//! Every path is opened component by component from `/` without following
//! a symlink, so nothing the build left behind can point the scan or the
//! upload outside the run's directory. A node checks each CID it receives,
//! so a file changed after the scan is refused, never published.
// Off Unix the commands only refuse to run.
#![cfg_attr(not(unix), allow(dead_code, clippy::unused_async))]

use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use anyhow::Context as _;
use anyhow::Result;
use clap::Subcommand;
use ghostrack_artifact_cid::Kind;
#[cfg(unix)]
use ghostrack_artifact_cid::{Collection, digest_reader, text};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The most files of a collection, as the artifact nodes take it
/// (`MAX_MEMBERS`).
pub(crate) const MAX_FILES: u64 = 256;
/// The most bytes of one artifact, as the artifact nodes take it.
pub(crate) const MAX_ARTIFACT_BYTES: u64 = 16 << 30;
/// The most artifacts of a run, as one grant admits them.
pub(crate) const MAX_ARTIFACTS: usize = 256;
/// The most bytes of an artifact's name.
pub(crate) const MAX_NAME_BYTES: usize = 255;

#[derive(Subcommand)]
pub(crate) enum BuilderCommand {
    /// The run's artifacts.
    Artifacts {
        #[command(subcommand)]
        command: ArtifactsCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum ArtifactsCommand {
    /// Compute the CIDs of the artifacts a manifest declares under a
    /// root, or of each entry directly inside a directory.
    Scan {
        /// The directory the manifest's paths are relative to.
        #[arg(long, requires = "manifest", required_unless_present = "directory")]
        root: Option<PathBuf>,
        /// JSON file: a list of `{name, path}`.
        #[arg(long, requires = "root")]
        manifest: Option<PathBuf>,
        /// A directory whose entries are the artifacts, by their names.
        #[arg(long, conflicts_with_all = ["root", "manifest"])]
        directory: Option<PathBuf>,
        /// Above this total no CID is computed: only the sizes are listed.
        #[arg(long)]
        max_total_bytes: Option<u64>,
    },
    /// Copy the artifacts, their symlinks followed, into a new directory
    /// of regular files and directories: each path under a root as its
    /// index, or each entry of a directory by its name. Run inside the
    /// build's sandbox, never as root.
    Stage {
        /// The directory the paths are relative to.
        #[arg(long, requires = "path", required_unless_present = "directory")]
        root: Option<PathBuf>,
        /// An artifact's path below the root, staged as its index (0, 1, …).
        #[arg(long = "path", requires = "root", allow_hyphen_values = true)]
        path: Vec<String>,
        /// A directory whose entries are the artifacts, by their names.
        #[arg(long, conflicts_with_all = ["root", "path"])]
        directory: Option<PathBuf>,
        /// The staging directory, made new.
        #[arg(long)]
        to: PathBuf,
        /// The most bytes staged in all.
        #[arg(long)]
        max_total_bytes: u64,
        /// When staging stops, in Unix seconds.
        #[arg(long)]
        deadline: i64,
    },
    /// Upload the artifacts a grant file names to the nearest artifact
    /// node that takes each.
    Publish {
        /// JSON file with the grant, the root and the artifacts.
        #[arg(long)]
        grant_file: PathBuf,
        /// JSON file: `{"nodes": [origin, …]}`.
        #[arg(long)]
        nodes: PathBuf,
    },
}

/// One artifact a manifest declares.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declared {
    pub name: String,
    pub path: String,
}

/// What `scan` prints for each artifact. `cid` is absent when a limit
/// was exceeded and nothing was hashed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Scanned {
    pub name: String,
    pub path: String,
    pub kind: Kind,
    pub cid: Option<String>,
    pub bytes: u64,
    pub files: u64,
}

/// One artifact of a grant file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ToPublish {
    pub name: String,
    pub path: String,
    pub cid: String,
    pub kind: Kind,
    pub bytes: u64,
    /// `Grant <token>`, the `Authorization` value of its upload.
    pub authorization: String,
}

/// The most bytes of an `Authorization` value: the proxy before the nodes
/// passes on no longer header value.
#[cfg(unix)]
const MAX_AUTHORIZATION_BYTES: usize = 4096;

/// The grant file the app writes for `publish`, root-only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GrantFile {
    /// The directory the artifacts' paths are relative to.
    pub root: PathBuf,
    pub artifacts: Vec<ToPublish>,
    /// When busy nodes are no longer waited for, in Unix seconds: before
    /// the run's builder lease ends. An hour from the start when absent.
    #[serde(default)]
    pub deadline: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct NodesFile {
    pub nodes: Vec<String>,
}

/// What `publish` prints for each artifact: the node's answer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Published {
    pub cid: String,
    pub node: String,
    #[serde(default)]
    pub https: Option<String>,
    #[serde(default)]
    pub radiroh: Option<String>,
}

pub(crate) async fn execute(command: &BuilderCommand) -> Result<Value> {
    let BuilderCommand::Artifacts { command } = command;
    #[cfg(unix)]
    match command {
        ArtifactsCommand::Scan {
            root,
            manifest,
            directory,
            max_total_bytes,
        } => {
            let source = match (root, manifest, directory) {
                (Some(root), Some(manifest), None) => {
                    let declared: Vec<Declared> = serde_json::from_slice(
                        &std::fs::read(manifest).context("read the manifest")?,
                    )
                    .context("invalid manifest")?;
                    Source::Manifest(root.clone(), declared)
                }
                (None, None, Some(directory)) => Source::Directory(directory.clone()),
                _ => anyhow::bail!("name --root and --manifest, or --directory"),
            };
            let max = *max_total_bytes;
            let scanned = tokio::task::spawn_blocking(move || scan(&source, max)).await??;
            Ok(serde_json::to_value(scanned)?)
        }
        ArtifactsCommand::Stage {
            root,
            path,
            directory,
            to,
            max_total_bytes,
            deadline,
        } => {
            let source = match (root, directory) {
                (Some(root), None) if !path.is_empty() => {
                    stage::Source::Paths(root.clone(), path.clone())
                }
                (None, Some(directory)) if path.is_empty() => {
                    stage::Source::Directory(directory.clone())
                }
                _ => anyhow::bail!("name --root and --path, or --directory"),
            };
            let (to, max, deadline) = (to.clone(), *max_total_bytes, *deadline);
            let staged =
                tokio::task::spawn_blocking(move || stage::stage(&source, &to, max, deadline))
                    .await??;
            Ok(serde_json::json!({ "staged": staged }))
        }
        ArtifactsCommand::Publish { grant_file, nodes } => {
            let grant: GrantFile = serde_json::from_slice(
                &tokio::fs::read(grant_file)
                    .await
                    .context("read the grant file")?,
            )
            .context("invalid grant file")?;
            let nodes: NodesFile = serde_json::from_slice(
                &tokio::fs::read(nodes)
                    .await
                    .context("read the nodes file")?,
            )
            .context("invalid nodes file")?;
            let published = publish(&client(true)?, &grant, &nodes.nodes, false).await?;
            Ok(serde_json::to_value(published)?)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = command;
        anyhow::bail!("artifacts are published from Linux builders only")
    }
}

/// Whether `path` is a relative path of plain components: no empty one,
/// `.` or `..`, and no NUL.
pub(crate) fn plain_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\0')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Whether `name` is an artifact's name: 1 to 255 bytes without control
/// characters.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.chars().any(char::is_control)
}

#[cfg(unix)]
mod stage;

#[cfg(unix)]
mod anchored {
    //! Paths opened one component at a time with `O_NOFOLLOW`.
    use std::ffi::OsStr;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::path::{Component, Path};

    use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, Stat, fstat, openat};

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    /// Any entry, never blocking on a FIFO, never through a symlink.
    const ENTRY: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY);

    /// An open entry and what it is.
    pub struct Entry {
        pub fd: OwnedFd,
        pub stat: Stat,
    }

    impl Entry {
        pub fn kind(&self) -> FileType {
            FileType::from_raw_mode(self.stat.st_mode)
        }

        pub fn size(&self) -> u64 {
            u64::try_from(self.stat.st_size).unwrap_or(0)
        }
    }

    /// The error of `path`, as a person reads it.
    pub fn describe(path: &str, error: &io::Error) -> String {
        match error.raw_os_error() {
            Some(code) if code == rustix::io::Errno::NOENT.raw_os_error() => {
                format!("{path} does not exist")
            }
            Some(code)
                if code == rustix::io::Errno::LOOP.raw_os_error()
                    || code == rustix::io::Errno::NOTDIR.raw_os_error() =>
            {
                format!("{path} is a symlink or under one")
            }
            _ => format!("{path} cannot be read ({error})"),
        }
    }

    /// An absolute directory, each component a real directory.
    pub fn open_root(path: &Path) -> io::Result<Entry> {
        let mut fd = openat(CWD, "/", DIRECTORY, Mode::empty())?;
        let mut absolute = false;
        for component in path.components() {
            match component {
                Component::RootDir => absolute = true,
                Component::Normal(name) => fd = openat(&fd, name, DIRECTORY, Mode::empty())?,
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
            }
        }
        if !absolute {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let stat = fstat(&fd)?;
        Ok(Entry { fd, stat })
    }

    /// The entry at `relative` below `dir` ('/'-joined plain parts): each
    /// part but the last a real directory, the last of any kind but a
    /// symlink.
    pub fn open(dir: &OwnedFd, relative: &str) -> io::Result<Entry> {
        let parts: Vec<&str> = relative.split('/').collect();
        let Some((last, parents)) = parts.split_last() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let mut current = dir.try_clone()?;
        for part in parents {
            current = openat(&current, OsStr::new(part), DIRECTORY, Mode::empty())?;
        }
        let fd = openat(&current, OsStr::new(last), ENTRY, Mode::empty())?;
        let stat = fstat(&fd)?;
        Ok(Entry { fd, stat })
    }

    /// The names directly inside a directory, sorted byte-wise.
    pub fn names(dir: &OwnedFd) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let name = std::str::from_utf8(bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the name {} is not UTF-8", String::from_utf8_lossy(bytes)),
                )
            })?;
            names.push(name.to_owned());
        }
        names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Ok(names)
    }
}

/// What `scan` reads.
#[cfg(unix)]
pub(crate) enum Source {
    Manifest(PathBuf, Vec<Declared>),
    Directory(PathBuf),
}

/// An artifact found on disk, before hashing.
#[cfg(unix)]
struct Found {
    name: String,
    path: String,
    kind: Kind,
    bytes: u64,
    /// A collection's members, by name, with their sizes; when more than
    /// [`MAX_FILES`] are found, the walk stops at one more.
    members: Vec<(String, u64)>,
}

/// A collection's members by the canonical walk: every regular file below
/// `dir`, symlinks and other kinds skipped, sorted by name; at most
/// `limit + 1`. A directory on another file system is refused.
#[cfg(unix)]
fn walk(dir: &anchored::Entry, limit: u64) -> Result<Vec<(String, u64)>, String> {
    use rustix::fs::FileType;

    let mut members = Vec::new();
    let mut pending = vec![String::new()];
    while let Some(prefix) = pending.pop() {
        let opened = if prefix.is_empty() {
            dir.fd.try_clone().map_err(|error| error.to_string())?
        } else {
            let entry = anchored::open(&dir.fd, &prefix)
                .map_err(|error| anchored::describe(&prefix, &error))?;
            if entry.kind() != FileType::Directory {
                return Err(format!("{prefix} changed while it was read"));
            }
            entry.fd
        };
        let names = anchored::names(&opened).map_err(|error| {
            let at = if prefix.is_empty() { "." } else { &prefix };
            format!("{at} cannot be read ({error})")
        })?;
        for name in names {
            let joined = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let stat = rustix::fs::statat(
                &opened,
                name.as_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|error| anchored::describe(&joined, &error.into()))?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    if stat.st_dev != dir.stat.st_dev {
                        return Err(format!("{joined} is a mount point"));
                    }
                    pending.push(joined);
                }
                FileType::RegularFile => {
                    members.push((joined, u64::try_from(stat.st_size).unwrap_or(0)));
                    if members.len() as u64 > limit {
                        return Ok(members);
                    }
                }
                _ => {}
            }
        }
    }
    members.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(members)
}

/// The artifact at `path` below `root`: a regular file or a directory.
#[cfg(unix)]
fn find(
    root: &anchored::Entry,
    name: &str,
    path: &str,
) -> Result<(Found, anchored::Entry), String> {
    use rustix::fs::FileType;

    let entry = anchored::open(&root.fd, path).map_err(|error| anchored::describe(path, &error))?;
    if entry.stat.st_dev != root.stat.st_dev {
        return Err(format!("{path} is a mount point"));
    }
    let found = match entry.kind() {
        FileType::RegularFile => Found {
            name: name.to_owned(),
            path: path.to_owned(),
            kind: Kind::Blob,
            bytes: entry.size(),
            members: Vec::new(),
        },
        FileType::Directory => {
            let members = walk(&entry, MAX_FILES).map_err(|error| format!("{path}: {error}"))?;
            Found {
                name: name.to_owned(),
                path: path.to_owned(),
                kind: Kind::Collection,
                bytes: members
                    .iter()
                    .fold(0_u64, |sum, (_, size)| sum.saturating_add(*size)),
                members,
            }
        }
        _ => return Err(format!("{path} is not a file or directory")),
    };
    Ok((found, entry))
}

/// The BLAKE3 digest and length of an open regular file.
#[cfg(unix)]
fn digest_entry(entry: anchored::Entry) -> std::io::Result<([u8; 32], u64)> {
    digest_reader(std::io::BufReader::new(std::fs::File::from(entry.fd)))
}

/// The CID of a found artifact, read again through `entry`.
#[cfg(unix)]
fn hash(found: &Found, entry: anchored::Entry) -> Result<(String, u64), String> {
    use rustix::fs::FileType;

    match found.kind {
        Kind::Blob => {
            let (digest, length) =
                digest_entry(entry).map_err(|error| anchored::describe(&found.path, &error))?;
            Ok((text(Kind::Blob, &digest), length))
        }
        Kind::Collection => {
            let mut hashes = Vec::with_capacity(found.members.len());
            let mut bytes = 0_u64;
            for (member, _) in &found.members {
                let at = format!("{}/{member}", found.path);
                let file = anchored::open(&entry.fd, member)
                    .map_err(|error| anchored::describe(&at, &error))?;
                if file.kind() != FileType::RegularFile {
                    return Err(format!("{at} changed while it was read"));
                }
                let (digest, length) =
                    digest_entry(file).map_err(|error| anchored::describe(&at, &error))?;
                bytes = bytes.saturating_add(length);
                hashes.push((member.clone(), digest));
            }
            Ok((Collection::new(hashes).cid(), bytes))
        }
    }
}

/// `scan`: every artifact's size and, within the limits, its CID.
///
/// # Errors
/// A declared path that is missing, a symlink or under one, not a file
/// or directory, or unreadable; a manifest that is not valid.
#[cfg(unix)]
pub(crate) fn scan(source: &Source, max_total_bytes: Option<u64>) -> Result<Vec<Scanned>> {
    use rustix::fs::FileType;

    let (root, declared) = match source {
        Source::Manifest(root, declared) => {
            anyhow::ensure!(
                declared.len() <= MAX_ARTIFACTS,
                "more than {MAX_ARTIFACTS} artifacts"
            );
            for artifact in declared {
                anyhow::ensure!(
                    valid_name(&artifact.name) && plain_relative(&artifact.path),
                    "invalid manifest entry {:?}",
                    artifact.name
                );
            }
            (root, declared.clone())
        }
        Source::Directory(directory) => {
            // A directory the run removed holds no artifacts.
            let opened = match anchored::open_root(directory) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Vec::new());
                }
                opened => opened,
            };
            let opened = opened.map_err(|error| {
                anyhow::anyhow!(anchored::describe("the artifacts directory", &error))
            })?;
            let names = anchored::names(&opened.fd).context("read the artifacts directory")?;
            anyhow::ensure!(
                names.len() <= MAX_ARTIFACTS,
                "more than {MAX_ARTIFACTS} artifacts"
            );
            let mut declared = Vec::new();
            for name in names {
                let stat = rustix::fs::statat(
                    &opened.fd,
                    name.as_str(),
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(|error| anyhow::anyhow!(anchored::describe(&name, &error.into())))?;
                match FileType::from_raw_mode(stat.st_mode) {
                    FileType::RegularFile | FileType::Directory => {}
                    FileType::Symlink => anyhow::bail!("{name} is a symlink"),
                    _ => anyhow::bail!("{name} is not a file or directory"),
                }
                anyhow::ensure!(valid_name(&name), "{name:?} is not a valid artifact name");
                declared.push(Declared {
                    name: name.clone(),
                    path: name,
                });
            }
            (directory, declared)
        }
    };
    let root = anchored::open_root(root).map_err(|error| {
        anyhow::anyhow!(anchored::describe(&root.display().to_string(), &error))
    })?;
    let mut found = Vec::with_capacity(declared.len());
    for artifact in &declared {
        found.push(find(&root, &artifact.name, &artifact.path).map_err(anyhow::Error::msg)?);
    }
    let total = found
        .iter()
        .fold(0_u64, |sum, (found, _)| sum.saturating_add(found.bytes));
    let within = found.len() <= MAX_ARTIFACTS
        && max_total_bytes.is_none_or(|max| total <= max)
        && found.iter().all(|(found, _)| {
            found.bytes <= MAX_ARTIFACT_BYTES && found.members.len() as u64 <= MAX_FILES
        });
    let mut scanned = Vec::with_capacity(found.len());
    for (found, entry) in found {
        let (cid, bytes) = if within {
            let (cid, bytes) = hash(&found, entry).map_err(anyhow::Error::msg)?;
            (Some(cid), bytes)
        } else {
            (None, found.bytes)
        };
        scanned.push(Scanned {
            files: match found.kind {
                Kind::Blob => 1,
                Kind::Collection => found.members.len() as u64,
            },
            name: found.name,
            path: found.path,
            kind: found.kind,
            cid,
            bytes,
        });
    }
    Ok(scanned)
}

/// A tar block.
#[cfg(unix)]
const BLOCK: u64 = 512;
/// The most a ustar header's size field holds in octal.
#[cfg(unix)]
const OCTAL_SIZE_MAX: u64 = 0o777_7777_7777;

#[cfg(unix)]
fn padded(bytes: u64) -> u64 {
    bytes.div_ceil(BLOCK) * BLOCK
}

/// A PAX `path` record: `LEN path=NAME\n`, its length counting itself.
#[cfg(unix)]
fn pax_path(name: &str) -> Vec<u8> {
    let rest = format!(" path={name}\n");
    let mut length = rest.len() + 1;
    while length.to_string().len() + rest.len() != length {
        length = length.to_string().len() + rest.len();
    }
    format!("{length}{rest}").into_bytes()
}

/// One ustar header block.
#[cfg(unix)]
fn ustar_header(name: &[u8], size: u64, kind: u8) -> [u8; 512] {
    let mut header = [0_u8; 512];
    let name = &name[..name.len().min(100)];
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    if size <= OCTAL_SIZE_MAX {
        header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    } else {
        // GNU's base-256: the high bit set, the size big-endian.
        header[124] = 0x80;
        header[128..136].copy_from_slice(&size.to_be_bytes());
    }
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

/// The header blocks of a member: a PAX header first when its name does
/// not fit ustar's 100 bytes.
#[cfg(unix)]
fn member_header(name: &str, size: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    if name.len() > 100 {
        let record = pax_path(name);
        out.extend_from_slice(&ustar_header(b"././@PaxHeader", record.len() as u64, b'x'));
        let start = out.len();
        out.extend_from_slice(&record);
        out.resize(
            start + usize::try_from(padded(record.len() as u64)).unwrap_or(0),
            0,
        );
    }
    out.extend_from_slice(&ustar_header(name.as_bytes(), size, b'0'));
    out
}

/// The length of a collection's tar: each member's headers, its data
/// padded to a block, and two zero blocks.
#[cfg(unix)]
fn tar_length(members: &[(String, u64)]) -> u64 {
    members.iter().fold(2 * BLOCK, |sum, (name, size)| {
        sum + member_header(name, *size).len() as u64 + padded(*size)
    })
}

/// How an upload's body went: its bytes sent so far, whether it ended,
/// and whether a file changed under it.
#[cfg(unix)]
#[derive(Default)]
struct Progress {
    sent: AtomicU64,
    done: AtomicBool,
    changed: AtomicBool,
}

/// The upload body of an artifact, as a stream: a blob's bytes, or a collection's tar,
/// produced on a blocking thread from files opened through `root`.
#[cfg(unix)]
fn body(
    root: Arc<anchored::Entry>,
    artifact: ToPublish,
    members: Vec<(String, u64)>,
    progress: &Arc<Progress>,
) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> + Send + Sync + 'static {
    use std::io::Read as _;

    let (sender, mut receiver) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(16);
    let producer = Arc::clone(progress);
    tokio::task::spawn_blocking(move || {
        let send = |chunk: Vec<u8>| -> bool {
            let length = chunk.len() as u64;
            let sent = sender.blocking_send(Ok(chunk)).is_ok();
            producer.sent.fetch_add(length, Ordering::Relaxed);
            sent
        };
        let fail = |why: &str| {
            producer.changed.store(true, Ordering::Relaxed);
            let _ = sender.blocking_send(Err(std::io::Error::other(why.to_owned())));
        };
        // Copy exactly `size` bytes of the file at `path` below `dir`.
        let copy = |dir: &std::os::fd::OwnedFd, path: &str, size: u64| -> bool {
            let Ok(entry) = anchored::open(dir, path) else {
                fail("a file changed");
                return false;
            };
            if entry.kind() != rustix::fs::FileType::RegularFile || entry.size() != size {
                fail("a file changed");
                return false;
            }
            let mut file = std::fs::File::from(entry.fd).take(size);
            let mut left = size;
            loop {
                let mut chunk = vec![0_u8; 64 * 1024];
                match file.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => {
                        chunk.truncate(read);
                        left -= read as u64;
                        if !send(chunk) {
                            return false;
                        }
                    }
                    Err(_) => {
                        fail("a file could not be read");
                        return false;
                    }
                }
            }
            if left != 0 {
                fail("a file changed");
                return false;
            }
            true
        };
        let finished = match artifact.kind {
            Kind::Blob => copy(&root.fd, &artifact.path, artifact.bytes),
            Kind::Collection => {
                let Ok(dir) = anchored::open(&root.fd, &artifact.path) else {
                    fail("the directory changed");
                    return;
                };
                let mut ok = true;
                for (name, size) in &members {
                    if !send(member_header(name, *size))
                        || !copy(&dir.fd, name, *size)
                        || !send(vec![0; usize::try_from(padded(*size) - size).unwrap_or(0)])
                    {
                        ok = false;
                        break;
                    }
                }
                ok && send(vec![0; 2 * 512])
            }
        };
        if finished {
            producer.done.store(true, Ordering::Relaxed);
        }
    });
    futures_util::stream::poll_fn(move |context| receiver.poll_recv(context))
}

/// The longest an upload's body may send nothing.
#[cfg(unix)]
const IDLE: Duration = Duration::from_mins(2);
/// How long a ping may take.
#[cfg(unix)]
const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// The first wait before nodes that were busy or did not answer are tried
/// again; it doubles up to [`LONGEST_WAIT`].
#[cfg(unix)]
const FIRST_WAIT: Duration = Duration::from_secs(1);
#[cfg(unix)]
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// How long busy nodes are waited for without a deadline.
#[cfg(unix)]
const DEFAULT_DEADLINE: Duration = Duration::from_hours(1);

#[cfg(unix)]
fn client(https_only: bool) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(https_only)
        .connect_timeout(Duration::from_secs(8))
        .build()?)
}

/// The median of three `GET /v1/ping` round trips, or none when one
/// failed.
#[cfg(unix)]
async fn round_trip(client: &reqwest::Client, origin: &str) -> Option<Duration> {
    let mut times = Vec::with_capacity(3);
    for _ in 0..3 {
        let started = Instant::now();
        let answer = client
            .get(format!("{origin}/v1/ping"))
            .timeout(PING_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !answer.status().is_success() {
            return None;
        }
        times.push(started.elapsed());
    }
    times.sort_unstable();
    Some(times[1])
}

/// The nodes by their median round trip, those that did not answer last.
#[cfg(unix)]
async fn nearest(client: &reqwest::Client, origins: &[String]) -> Vec<String> {
    let timed =
        futures_util::future::join_all(origins.iter().map(|origin| round_trip(client, origin)))
            .await;
    let mut ranked: Vec<(Option<Duration>, usize)> = timed
        .into_iter()
        .enumerate()
        .map(|(index, time)| (time, index))
        .collect();
    ranked.sort_by_key(|(time, index)| (time.is_none(), *time, *index));
    ranked
        .into_iter()
        .map(|(_, index)| origins[index].clone())
        .collect()
}

/// How one upload to one node ended.
#[cfg(unix)]
enum Sent {
    Taken(Published),
    /// The node refused this artifact (its size, its storage, the grant):
    /// the next node is tried for it, and this one for the next artifact.
    Refused(String),
    /// The node was busy or did not answer: tried again after a wait.
    Unavailable(String),
    /// The artifact is not what was granted: no node would take it.
    Changed(String),
}

#[cfg(unix)]
async fn send(
    client: &reqwest::Client,
    origin: &str,
    root: &Arc<anchored::Entry>,
    artifact: &ToPublish,
    members: &[(String, u64)],
) -> Sent {
    let length = match artifact.kind {
        Kind::Blob => artifact.bytes,
        Kind::Collection => tar_length(members),
    };
    let progress = Arc::new(Progress::default());
    let request = client
        .put(format!("{origin}/v1/uploads/{}", artifact.cid))
        .header(reqwest::header::AUTHORIZATION, &artifact.authorization)
        .header(reqwest::header::CONTENT_LENGTH, length)
        .body(reqwest::Body::wrap_stream(body(
            Arc::clone(root),
            artifact.clone(),
            members.to_vec(),
            &progress,
        )))
        .send();
    tokio::pin!(request);
    // After the body, the node imports what it received: a second per
    // 100 MiB beyond the idle bound.
    let finishing = IDLE + Duration::from_secs(artifact.bytes / (100 << 20));
    let mut last = (0_u64, Instant::now());
    let response = loop {
        tokio::select! {
            response = &mut request => break Some(response),
            () = tokio::time::sleep(Duration::from_secs(1)) => {
                let sent = progress.sent.load(Ordering::Relaxed);
                if sent != last.0 {
                    last = (sent, Instant::now());
                }
                let bound = if progress.done.load(Ordering::Relaxed) { finishing } else { IDLE };
                if last.1.elapsed() > bound {
                    break None;
                }
            }
        }
    };
    if progress.changed.load(Ordering::Relaxed) {
        return Sent::Changed(format!("{} changed after it was scanned", artifact.name));
    }
    let Some(Ok(mut response)) = response else {
        return Sent::Unavailable(NO_ANSWER.into());
    };
    let status = response.status();
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        if body.len() + chunk.len() > 4096 {
            break;
        }
        body.extend_from_slice(&chunk);
    }
    if status == reqwest::StatusCode::CREATED {
        return match serde_json::from_slice::<Published>(&body) {
            Ok(published) if published.cid == artifact.cid => Sent::Taken(published),
            _ => Sent::Refused("an unexpected answer".into()),
        };
    }
    let code = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| value.get("code")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| status.as_u16().to_string());
    if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
        return Sent::Changed(format!(
            "{} changed after it was scanned ({})",
            artifact.name,
            code.replace('_', " ")
        ));
    }
    // All of a node's upload slots taken, or a proxy before it without
    // an answer: a moment later it may take the artifact.
    if matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
    ) {
        return Sent::Unavailable(code.replace('_', " "));
    }
    Sent::Refused(code.replace('_', " "))
}

/// Why a node was passed over that did not answer.
#[cfg(unix)]
const NO_ANSWER: &str = "no answer";

/// `publish`: each artifact to the nearest node that takes it. A node
/// that refuses an artifact is passed over for that artifact; one that
/// does not answer goes to the end of the order. When every node that may
/// take an artifact was busy or did not answer, they are tried again after
/// a growing wait, until the grant file's deadline.
///
/// # Errors
/// An artifact no node took by the deadline, or one changed since its
/// scan.
#[cfg(unix)]
pub(crate) async fn publish(
    client: &reqwest::Client,
    grant: &GrantFile,
    origins: &[String],
    allow_http: bool,
) -> Result<Vec<Published>> {
    anyhow::ensure!(
        grant.artifacts.iter().all(|artifact| {
            artifact.authorization.starts_with("Grant ")
                && !artifact.authorization.contains(['\r', '\n'])
                && artifact.authorization.len() <= MAX_AUTHORIZATION_BYTES
        }),
        "invalid grant file"
    );
    for origin in origins {
        let scheme_ok =
            origin.starts_with("https://") || (allow_http && origin.starts_with("http://"));
        anyhow::ensure!(
            scheme_ok && !origin.ends_with('/') && reqwest::Url::parse(origin).is_ok(),
            "invalid node origin {origin}"
        );
    }
    anyhow::ensure!(!origins.is_empty(), "no artifact node is online");
    let root = {
        let path = grant.root.clone();
        Arc::new(
            tokio::task::spawn_blocking(move || {
                anchored::open_root(&path).map_err(|error| {
                    anyhow::anyhow!(anchored::describe(&path.display().to_string(), &error))
                })
            })
            .await??,
        )
    };
    let left = grant.deadline.map_or(DEFAULT_DEADLINE, |at| {
        Duration::from_secs(
            u64::try_from(at.saturating_sub(chrono::Utc::now().timestamp())).unwrap_or(0),
        )
    });
    let deadline = Instant::now()
        .checked_add(left)
        .unwrap_or_else(|| Instant::now() + DEFAULT_DEADLINE);
    let mut nodes = nearest(client, origins).await;
    let mut published = Vec::with_capacity(grant.artifacts.len());
    for artifact in &grant.artifacts {
        anyhow::ensure!(plain_relative(&artifact.path), "invalid grant file");
        let members = match artifact.kind {
            Kind::Blob => Vec::new(),
            Kind::Collection => {
                let root = Arc::clone(&root);
                let path = artifact.path.clone();
                let members = tokio::task::spawn_blocking(move || {
                    let dir = anchored::open(&root.fd, &path)
                        .map_err(|error| anchored::describe(&path, &error))?;
                    if dir.stat.st_dev != root.stat.st_dev
                        || dir.kind() != rustix::fs::FileType::Directory
                    {
                        return Err(format!("{path} changed after it was scanned"));
                    }
                    walk(&dir, MAX_FILES)
                })
                .await?
                .map_err(anyhow::Error::msg)?;
                let total = members
                    .iter()
                    .fold(0_u64, |sum, (_, size)| sum.saturating_add(*size));
                anyhow::ensure!(
                    total == artifact.bytes && members.len() as u64 <= MAX_FILES,
                    "{} changed after it was scanned",
                    artifact.name
                );
                members
            }
        };
        let mut reason = String::from("no node is online");
        // The nodes that refused this artifact.
        let mut refused: Vec<String> = Vec::new();
        let mut wait = FIRST_WAIT;
        let answer = 'tried: loop {
            let mut unavailable = false;
            for origin in nodes.clone() {
                if refused.contains(&origin) {
                    continue;
                }
                match send(client, &origin, &root, artifact, &members).await {
                    Sent::Taken(answer) => break 'tried answer,
                    Sent::Changed(why) => anyhow::bail!(why),
                    Sent::Refused(why) => {
                        reason = why;
                        refused.push(origin);
                    }
                    Sent::Unavailable(why) => {
                        unavailable = true;
                        if why == NO_ANSWER {
                            // Tried last from now on.
                            nodes.retain(|node| *node != origin);
                            nodes.push(origin);
                        }
                        reason = why;
                    }
                }
            }
            if !unavailable || Instant::now() + wait > deadline {
                anyhow::bail!("no artifact node took {} ({reason})", artifact.name);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(LONGEST_WAIT);
        };
        published.push(answer);
    }
    Ok(published)
}

#[cfg(all(test, unix))]
mod tests;
