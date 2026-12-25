//! `stage`: the run's artifacts copied, with every symlink followed, into
//! a directory of regular files and directories only (item 505). It runs
//! inside the build's own sandbox with the steps' own rights, so a link
//! reaches only what the build could already read. Root then scans and
//! publishes the staged copy with its own code, which follows no link.
//!
//! This code follows links on purpose and stays apart from [`super::anchored`]
//! and the scan's walk, which never do. A regular file on the staging
//! directory's device is hard-linked; anything else is copied. Every bound
//! holds while staging: the bytes read, the files of one artifact, the
//! entries visited, the depth and the deadline.
use std::ffi::OsStr;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use rustix::io::Errno;

use super::{MAX_ARTIFACT_BYTES, MAX_ARTIFACTS, MAX_FILES, plain_relative, valid_name};

/// The most directory entries visited in all: bounds a fan-out of linked
/// directories. Four times the files a run's artifacts may hold, so that
/// no run within the documented limits meets it.
pub(crate) const MAX_ENTRIES: u64 = MAX_ARTIFACTS as u64 * MAX_FILES * 4;
/// The most directories nested in one artifact.
pub(crate) const MAX_DEPTH: usize = 64;

/// A directory, through any symlink.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
/// Any entry, through any symlink, never blocking on a FIFO or a device.
const ENTRY: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);
/// A staged copy: a new file only.
const CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// What `stage` reads.
pub(crate) enum Source {
    /// `--root DIR --path P…`: each `DIR/P` staged as `DEST/<i>`.
    Paths(std::path::PathBuf, Vec<String>),
    /// `--directory DIR`: each `DIR/<name>` staged as `DEST/<name>`.
    Directory(std::path::PathBuf),
}

/// A size as people read it: `10 GiB`, `512 MiB`, as the app writes it.
fn size_text(bytes: u64) -> String {
    if bytes >= 1 << 30 && bytes.is_multiple_of(1 << 30) {
        format!("{}\u{a0}GiB", bytes >> 30)
    } else {
        format!("{}\u{a0}MiB", bytes.div_ceil(1 << 20))
    }
}

/// Whether a hard link that failed with `error` is made a copy instead:
/// another device, or `fs.protected_hardlinks` (another user's file), or
/// no `/proc` to link the open file through.
pub(crate) fn copy_instead(error: Errno) -> bool {
    matches!(
        error,
        Errno::XDEV | Errno::PERM | Errno::NOENT | Errno::MLINK | Errno::ACCESS
    )
}

/// The bounds and counts of one staging.
struct Stager {
    max_total_bytes: u64,
    /// Unix seconds.
    deadline: i64,
    /// The staging directory: files on its device are hard-linked.
    staging: Stat,
    total: u64,
    entries: u64,
}

/// One artifact being staged: its name in messages and its counts.
struct Artifact<'a> {
    name: &'a str,
    bytes: u64,
    files: u64,
}

/// Whether `error` says that a path leads to nothing: it is gone, or its
/// link dangles, runs through a file or loops.
fn leads_nowhere(error: Errno) -> bool {
    matches!(error, Errno::NOENT | Errno::NOTDIR | Errno::LOOP)
}

fn describe(path: &str, error: Errno) -> String {
    if leads_nowhere(error) {
        format!("{path} does not exist")
    } else {
        format!("{path} cannot be read ({})", io::Error::from(error))
    }
}

impl Stager {
    fn in_time(&self) -> Result<(), String> {
        if chrono::Utc::now().timestamp() >= self.deadline {
            return Err("the artifacts were not staged by the time limit".into());
        }
        Ok(())
    }

    /// Count `bytes` more of `artifact`, within the bounds.
    fn count(&mut self, artifact: &mut Artifact<'_>, bytes: u64) -> Result<(), String> {
        artifact.bytes = artifact.bytes.saturating_add(bytes);
        self.total = self.total.saturating_add(bytes);
        if artifact.bytes > MAX_ARTIFACT_BYTES {
            return Err(format!(
                "{} is larger than {}",
                artifact.name,
                size_text(MAX_ARTIFACT_BYTES)
            ));
        }
        if self.total > self.max_total_bytes {
            return Err(format!(
                "the artifacts are larger than {} in all",
                size_text(self.max_total_bytes)
            ));
        }
        Ok(())
    }

    /// Stage the open regular file `file` (of `stat`) as `name` in `into`:
    /// a hard link on the staging device, else a copy counted as it is
    /// read.
    fn file(
        &mut self,
        artifact: &mut Artifact<'_>,
        file: OwnedFd,
        stat: &Stat,
        into: &OwnedFd,
        name: &OsStr,
    ) -> Result<(), String> {
        artifact.files += 1;
        if artifact.files > MAX_FILES {
            return Err(format!("{} has more than {MAX_FILES} files", artifact.name));
        }
        if stat.st_dev == self.staging.st_dev {
            let proc = format!("/proc/self/fd/{}", file.as_raw_fd());
            match rustix::fs::linkat(CWD, proc.as_str(), into, name, AtFlags::SYMLINK_FOLLOW) {
                Ok(()) => {
                    // The same inode: nothing of the build runs while it
                    // is staged, and root's scan measures it again.
                    return self.count(artifact, u64::try_from(stat.st_size).unwrap_or(0));
                }
                Err(error) if copy_instead(error) => {}
                Err(error) => {
                    return Err(format!(
                        "{} could not be staged ({})",
                        artifact.name,
                        io::Error::from(error)
                    ));
                }
            }
        }
        let created = openat(into, name, CREATE, Mode::from_raw_mode(0o644)).map_err(|error| {
            format!(
                "{} could not be staged ({})",
                artifact.name,
                io::Error::from(error)
            )
        })?;
        let mut reader = std::fs::File::from(file);
        let mut writer = std::fs::File::from(created);
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            self.in_time()?;
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(format!("{} cannot be read ({error})", artifact.name));
                }
            };
            self.count(artifact, read as u64)?;
            writer
                .write_all(&buffer[..read])
                .map_err(|error| format!("{} could not be staged ({error})", artifact.name))?;
        }
        Ok(())
    }

    /// Stage the open directory `dir` into the directory `into`, its
    /// entries through their links; `path` names it in messages, `above`
    /// holds the directories on the way to it.
    fn directory(
        &mut self,
        artifact: &mut Artifact<'_>,
        dir: &OwnedFd,
        path: &str,
        into: &OwnedFd,
        above: &mut Vec<Stat>,
    ) -> Result<(), String> {
        if above.len() > MAX_DEPTH {
            return Err(format!("{path} is nested more than {MAX_DEPTH} deep"));
        }
        let mut names = Vec::new();
        for entry in Dir::read_from(dir).map_err(|error| describe(path, error))? {
            let entry = entry.map_err(|error| describe(path, error))?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            self.entries += 1;
            if self.entries > MAX_ENTRIES {
                return Err(format!(
                    "the artifacts have more than {MAX_ENTRIES} entries in all"
                ));
            }
            let name = std::str::from_utf8(bytes)
                .map_err(|_| format!("the name {} is not UTF-8", String::from_utf8_lossy(bytes)))?;
            names.push(name.to_owned());
        }
        names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for name in names {
            self.in_time()?;
            let joined = format!("{path}/{name}");
            // Stat first: a FIFO or device behind a link is never opened.
            let stat = match statat(dir, name.as_str(), AtFlags::empty()) {
                Ok(stat) => stat,
                // A dangling link, or one gone meanwhile: skipped.
                Err(error) if leads_nowhere(error) => continue,
                Err(error) => return Err(describe(&joined, error)),
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => {
                    let file = match openat(dir, name.as_str(), ENTRY, Mode::empty()) {
                        Ok(file) => file,
                        Err(error) if leads_nowhere(error) => continue,
                        Err(error) => return Err(describe(&joined, error)),
                    };
                    let stat = fstat(&file).map_err(|error| describe(&joined, error))?;
                    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                        continue;
                    }
                    self.file(artifact, file, &stat, into, OsStr::new(&name))?;
                }
                FileType::Directory => {
                    let inner = match openat(dir, name.as_str(), DIRECTORY, Mode::empty()) {
                        Ok(inner) => inner,
                        Err(error) if leads_nowhere(error) => continue,
                        Err(error) => return Err(describe(&joined, error)),
                    };
                    let stat = fstat(&inner).map_err(|error| describe(&joined, error))?;
                    self.nested(artifact, &inner, &stat, &joined, into, &name, above)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// A directory inside an artifact: made in `into` as `name`, refused
    /// when it is one of the directories above it.
    #[allow(clippy::too_many_arguments)]
    fn nested(
        &mut self,
        artifact: &mut Artifact<'_>,
        dir: &OwnedFd,
        stat: &Stat,
        path: &str,
        into: &OwnedFd,
        name: &str,
        above: &mut Vec<Stat>,
    ) -> Result<(), String> {
        if above
            .iter()
            .any(|seen| seen.st_dev == stat.st_dev && seen.st_ino == stat.st_ino)
        {
            return Err(format!("{path} is a directory cycle"));
        }
        rustix::fs::mkdirat(into, name, Mode::from_raw_mode(0o755))
            .map_err(|error| format!("{path} could not be staged ({})", io::Error::from(error)))?;
        let made = openat(into, name, DIRECTORY.union(OFlags::NOFOLLOW), Mode::empty())
            .map_err(|error| format!("{path} could not be staged ({})", io::Error::from(error)))?;
        above.push(*stat);
        let staged = self.directory(artifact, dir, path, &made, above);
        above.pop();
        staged
    }

    /// Stage the artifact at `source` (`path` in messages) as `name` in
    /// `into`: a regular file or a directory, through any link.
    fn artifact(
        &mut self,
        source: &Path,
        path: &str,
        into: &OwnedFd,
        name: &str,
    ) -> Result<(), String> {
        self.in_time()?;
        let not_one = || format!("{path} is not a file or directory");
        let stat = statat(CWD, source, AtFlags::empty()).map_err(|error| describe(path, error))?;
        let mut artifact = Artifact {
            name: path,
            bytes: 0,
            files: 0,
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                let file = openat(CWD, source, ENTRY, Mode::empty())
                    .map_err(|error| describe(path, error))?;
                let stat = fstat(&file).map_err(|error| describe(path, error))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(not_one());
                }
                self.file(&mut artifact, file, &stat, into, OsStr::new(name))
            }
            FileType::Directory => {
                let dir = openat(CWD, source, DIRECTORY, Mode::empty())
                    .map_err(|error| describe(path, error))?;
                let stat = fstat(&dir).map_err(|error| describe(path, error))?;
                self.nested(
                    &mut artifact,
                    &dir,
                    &stat,
                    path,
                    into,
                    name,
                    &mut Vec::new(),
                )
            }
            _ => Err(not_one()),
        }
    }
}

/// The names directly inside `dir`, through any link, sorted byte-wise.
fn names(dir: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let raw = entry.file_name();
        let name = raw.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the name {} is not UTF-8",
                    String::from_utf8_lossy(raw.as_bytes())
                ),
            )
        })?;
        names.push(name.to_owned());
    }
    names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

/// `stage`: the artifacts of `source` staged in the new directory `to`;
/// how many were staged.
///
/// # Errors
/// A declared path that is missing or not a file or directory, an
/// artifact name that is not valid, a bound exceeded, `to` already
/// there, or a file that cannot be read or staged.
pub(crate) fn stage(
    source: &Source,
    to: &Path,
    max_total_bytes: u64,
    deadline: i64,
) -> anyhow::Result<u64> {
    // Each artifact: its source, its name in messages and its staged name.
    let artifacts: Vec<(std::path::PathBuf, String, String)> = match source {
        Source::Paths(root, paths) => {
            anyhow::ensure!(
                paths.len() <= MAX_ARTIFACTS,
                "more than {MAX_ARTIFACTS} artifacts"
            );
            for path in paths {
                anyhow::ensure!(plain_relative(path), "invalid path {path:?}");
            }
            paths
                .iter()
                .enumerate()
                .map(|(index, path)| (root.join(path), path.clone(), index.to_string()))
                .collect()
        }
        Source::Directory(directory) => {
            let names = match names(directory) {
                // A directory the run removed holds no artifacts.
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    anyhow::bail!("{error}")
                }
                Err(error) => anyhow::bail!("the artifacts directory cannot be read ({error})"),
                Ok(names) => names,
            };
            anyhow::ensure!(
                names.len() <= MAX_ARTIFACTS,
                "more than {MAX_ARTIFACTS} artifacts"
            );
            for name in &names {
                anyhow::ensure!(valid_name(name), "{name:?} is not a valid artifact name");
            }
            names
                .into_iter()
                .map(|name| (directory.join(&name), name.clone(), name))
                .collect()
        }
    };
    match std::fs::create_dir(to) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            anyhow::bail!("{} already exists", to.display())
        }
        Err(error) => anyhow::bail!("{} could not be made ({error})", to.display()),
    }
    let into = openat(CWD, to, DIRECTORY.union(OFlags::NOFOLLOW), Mode::empty())
        .map_err(|error| anyhow::anyhow!("{} could not be opened ({error})", to.display()))?;
    let staging = fstat(into.as_fd())
        .map_err(|error| anyhow::anyhow!("{} could not be read ({error})", to.display()))?;
    let mut stager = Stager {
        max_total_bytes,
        deadline,
        staging,
        total: 0,
        entries: 0,
    };
    for (source, path, name) in &artifacts {
        stager
            .artifact(source, path, &into, name)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(artifacts.len() as u64)
}
