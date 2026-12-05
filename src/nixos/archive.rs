use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write as _},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use futures_util::{StreamExt as _, stream};
use reqwest::{Client, StatusCode, Url, header};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio_util::io::ReaderStream;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    build::{Build, PUBLIC_KEY, PathInfo, nix, store_basename},
    https_url,
};
use crate::{ApiClient, api::is_transient};

const MAX_SOURCE: u64 = 256 * 1024 * 1024;
const MAX_PRIVATE: u64 = 8 * 1024 * 1024 * 1024;
const MAX_MANIFEST: usize = 32 * 1024 * 1024;
const MAX_NARINFO: usize = 64 * 1024;
// Attempts after an unknown outcome or a retryable rejection.
const ATTEMPTS: u32 = 3;
// The location receives for up to two hours after the grant was checked,
// then publishes. The grant's lifetime does not bound a started upload.
const PUT_TIMEOUT: Duration = Duration::from_mins(150);
// How long an upload waits while the account's other uploads hold the
// location's slots for it.
const BUSY_WAIT: Duration = Duration::from_mins(10);
const BUSY_RETRY: Duration = Duration::from_secs(30);
const BUSY_RETRY_MAX: Duration = Duration::from_mins(1);

pub(super) struct Archive {
    pub manifest_sha256: String,
    pub source_sha256: String,
    file: PathBuf,
    root: String,
    _scratch: Option<tempfile::TempDir>,
}

/// The file names of an archive kept in a directory (`ghost nixos builder
/// build --out`): the v1 frame and its figures.
const ARCHIVE_FILE: &str = "generation.ghnupl";
const FIGURES_FILE: &str = "generation.json";

/// An archive's figures: what `ghost nixos builder build` prints and keeps
/// beside the archive.
#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
pub(super) struct Figures {
    pub root_path: String,
    pub manifest_sha256: String,
    pub source_sha256: String,
}

#[derive(Deserialize)]
pub(super) struct Grant {
    url: String,
    #[serde(deserialize_with = "super::password")]
    token: Zeroizing<String>,
    expires_at: u64,
}

#[derive(Deserialize)]
struct PublicationReceipt {
    generation_id: Uuid,
    root_path: String,
}

/// A location's `202` to an upload sent with `Prefer: respond-async`: it
/// holds the generation and publishes it on its own.
#[derive(Deserialize)]
struct AcceptedReceipt {
    generation_id: Uuid,
    state: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Published,
    Accepted,
    Rejected(StatusCode),
    // The account's other uploads are in progress: retry after this long.
    Busy(Duration),
    Unknown,
}

struct Retries {
    failures: u32,
    busy_until: Instant,
}

impl Retries {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            busy_until: now + BUSY_WAIT,
        }
    }

    // The wait before the next attempt, or `None` once attempts run out.
    // Waiting for the account's other uploads uses no attempt while it lasts.
    fn after(&mut self, busy: Option<Duration>, now: Instant) -> Option<Duration> {
        if let Some(wait) = busy
            && now + wait <= self.busy_until
        {
            return Some(wait);
        }
        self.failures += 1;
        (self.failures < ATTEMPTS).then(|| Duration::from_secs(1 << (self.failures - 1)))
    }
}

fn retry_after(headers: &header::HeaderMap) -> Duration {
    headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(BUSY_RETRY, |seconds| {
            Duration::from_secs(seconds).clamp(Duration::from_secs(1), BUSY_RETRY_MAX)
        })
}

impl Archive {
    pub fn figures(&self) -> Figures {
        Figures {
            root_path: self.root.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            source_sha256: self.source_sha256.clone(),
        }
    }

    /// Keep the archive in `directory` with its figures, for a later
    /// [`Archive::open`] (the builder's send step).
    pub fn persist(self, directory: &Path) -> Result<Figures> {
        fs::create_dir_all(directory)?;
        let file = directory.join(ARCHIVE_FILE);
        if fs::rename(&self.file, &file).is_err() {
            fs::copy(&self.file, &file).context("keep the generation archive")?;
        }
        let figures = self.figures();
        fs::write(directory.join(FIGURES_FILE), serde_json::to_vec(&figures)?)?;
        Ok(figures)
    }

    /// The archive [`Archive::persist`] kept in `directory`.
    pub fn open(directory: &Path) -> Result<Self> {
        let figures: Figures = serde_json::from_slice(
            &fs::read(directory.join(FIGURES_FILE)).context("read the archive's figures")?,
        )
        .context("invalid archive figures")?;
        let file = directory.join(ARCHIVE_FILE);
        ensure!(file.is_file(), "the generation archive is missing");
        Ok(Self {
            manifest_sha256: figures.manifest_sha256,
            source_sha256: figures.source_sha256,
            file,
            root: figures.root_path,
            _scratch: None,
        })
    }

    /// Send the archive with `grant`, the generation's upload grant (no
    /// account key: a builder has the grant alone), with the same retries
    /// as [`Archive::upload`] while the grant is valid. With `accepted`,
    /// the location may answer once it holds the archive: the second value
    /// says whether it did, before publishing.
    pub async fn send_with(
        &self,
        client: &Client,
        grant: &Grant,
        accepted: bool,
    ) -> Result<(Uuid, bool)> {
        let url = https_url(&grant.url)?;
        let generation = url
            .path()
            .strip_prefix("/v1/nix/uploads/")
            .and_then(|id| Uuid::try_parse(id).ok())
            .context("Nix cache returned an unexpected upload path")?;
        let mut retries = Retries::new(Instant::now());
        loop {
            let mut busy = None;
            match self.send(client, generation, grant, accepted).await? {
                Sent::Published => return Ok((generation, false)),
                Sent::Accepted => return Ok((generation, true)),
                Sent::Busy(wait) => busy = Some(wait),
                Sent::Rejected(status) => ensure!(
                    status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT,
                    "Nix cache rejected generation {generation} ({status})"
                ),
                Sent::Unknown => {}
            }
            let Some(wait) = retries.after(busy, Instant::now()) else {
                ensure!(
                    busy.is_none(),
                    "Nix cache stayed busy with the account's other uploads; \
                     generation {generation} was not uploaded"
                );
                anyhow::bail!("upload outcome for generation {generation} is unknown")
            };
            tokio::time::sleep(wait).await;
        }
    }

    pub async fn upload(&self, api: &ApiClient, client: &Client, generation: Uuid) -> Result<()> {
        let target = format!("/cache/uploads/{generation}/credential");
        let mut retries = Retries::new(Instant::now());
        loop {
            let mut busy = None;
            let result = api.app("nix", "GET", &target, None, None).await;
            match result {
                Ok(value) => {
                    let grant: Grant =
                        serde_json::from_value(value).context("invalid Nix upload grant")?;
                    match self.send(client, generation, &grant, false).await? {
                        Sent::Published | Sent::Accepted => return Ok(()),
                        Sent::Busy(wait) => busy = Some(wait),
                        Sent::Rejected(status) => ensure!(
                            status.is_server_error()
                                || matches!(
                                    status,
                                    StatusCode::REQUEST_TIMEOUT | StatusCode::UNAUTHORIZED
                                ),
                            "Nix cache rejected generation {generation} ({status})"
                        ),
                        Sent::Unknown => {}
                    }
                }
                Err(error)
                    if is_transient(&error)
                        || crate::api::rejection(&error)
                            .is_some_and(|error| error.status == 404) => {}
                Err(error) => return Err(error),
            }
            let Some(wait) = retries.after(busy, Instant::now()) else {
                ensure!(
                    busy.is_none(),
                    "Nix cache stayed busy with the account's other uploads; \
                     generation {generation} was not uploaded"
                );
                anyhow::bail!("upload outcome for generation {generation} is unknown")
            };
            tokio::time::sleep(wait).await;
        }
    }

    async fn send(
        &self,
        client: &Client,
        generation: Uuid,
        grant: &Grant,
        accepted: bool,
    ) -> Result<Sent> {
        let url = https_url(&grant.url)?;
        ensure!(
            url.path() == format!("/v1/nix/uploads/{generation}"),
            "Nix cache returned an unexpected upload path"
        );
        let file = tokio::fs::File::open(&self.file).await?;
        let length = file.metadata().await?.len();
        // The grant must be valid when the upload starts, not until it ends.
        if grant.expires_at <= chrono::Utc::now().timestamp().unsigned_abs() {
            return Ok(Sent::Unknown);
        }
        let response = put_request(client, url, grant, length, accepted)
            .body(reqwest::Body::wrap_stream(ReaderStream::new(file)))
            .timeout(PUT_TIMEOUT)
            .send()
            .await;
        let Ok(mut response) = response else {
            return Ok(Sent::Unknown);
        };
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Ok(Sent::Busy(retry_after(response.headers())));
        }
        if !answers(status, accepted) {
            return Ok(Sent::Rejected(status));
        }
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if body.len() + chunk.len() <= 4096 => {
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                _ => return Ok(Sent::Unknown),
            }
        }
        Ok(received(status, &body, generation, &self.root))
    }
}

/// The upload's `PUT`: with `accepted`, it prefers `202` once the location
/// holds the archive.
fn put_request(
    client: &Client,
    url: reqwest::Url,
    grant: &Grant,
    length: u64,
    accepted: bool,
) -> reqwest::RequestBuilder {
    let request = client
        .put(url)
        .bearer_auth(grant.token.as_str())
        .header(header::CONTENT_LENGTH, length);
    if accepted {
        request.header("prefer", "respond-async")
    } else {
        request
    }
}

/// Whether `status` is an answer to read: `200`, and `202` only when the
/// upload preferred it.
fn answers(status: StatusCode, accepted: bool) -> bool {
    status == StatusCode::OK || (accepted && status == StatusCode::ACCEPTED)
}

/// What an answer's body says about the generation. A location that
/// answered at once and published since keeps the connection moving with
/// spaces before its receipt, which JSON skips.
fn received(status: StatusCode, body: &[u8], generation: Uuid, root: &str) -> Sent {
    if status == StatusCode::ACCEPTED {
        return match serde_json::from_slice::<AcceptedReceipt>(body) {
            Ok(receipt) if receipt.generation_id == generation && receipt.state == "accepted" => {
                Sent::Accepted
            }
            _ => Sent::Unknown,
        };
    }
    match serde_json::from_slice::<PublicationReceipt>(body) {
        Ok(receipt) if receipt.generation_id == generation && receipt.root_path == root => {
            Sent::Published
        }
        _ => Sent::Unknown,
    }
}

pub(super) async fn prepare(
    client: &Client,
    candidate: &Build,
    idempotency_key: &str,
) -> Result<Archive> {
    prepare_from(client, candidate, idempotency_key, None).await
}

/// [`prepare`] with `source` as the generation's source archive, its bytes
/// kept as they are (a remote build packs the source the account uploaded).
pub(super) async fn prepare_with_source(
    client: &Client,
    candidate: &Build,
    idempotency_key: &str,
    source: &Path,
) -> Result<Archive> {
    prepare_from(client, candidate, idempotency_key, Some(source)).await
}

async fn prepare_from(
    client: &Client,
    candidate: &Build,
    idempotency_key: &str,
    given: Option<&Path>,
) -> Result<Archive> {
    let scratch = tempfile::Builder::new().prefix("ghost-nixos-").tempdir()?;
    let cache = scratch.path().join("cache");
    tokio::fs::create_dir(&cache).await?;
    let public = public_paths(client, &cache, candidate).await?;
    let private: Vec<_> = candidate
        .closure
        .iter()
        .filter(|(path, _)| !public.contains(*path))
        .collect();
    let expanded = private
        .iter()
        .try_fold(0_u64, |size, (_, info)| size.checked_add(info.nar_size));
    ensure!(
        expanded.is_some_and(|size| size <= MAX_PRIVATE),
        "private closure exceeds 8 GiB"
    );
    let key = scratch.path().join("syntax.key");
    let seed = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
        [
            b"ghostrack/nix/upload-syntax/v1\0".as_slice(),
            idempotency_key.as_bytes(),
        ]
        .concat(),
    )));
    let signing_key = SigningKey::from_bytes(&seed);
    let key_bytes = Zeroizing::new(signing_key.to_keypair_bytes());
    let mut encoded = Zeroizing::new(String::from("ghostrack-upload-1:"));
    STANDARD.encode_string(&key_bytes[..], &mut encoded);
    tokio::fs::write(&key, encoded.as_bytes()).await?;
    if !private.is_empty() {
        export(&cache, &key, &private).await?;
    }
    let source = scratch.path().join("source.tar.zst");
    stage_source(given, &source, &candidate.source).await?;
    let paths = private
        .into_iter()
        .map(|(path, _)| path.to_owned())
        .collect();
    let root = candidate.root.clone();
    tokio::task::spawn_blocking(move || pack(scratch, &cache, &source, paths, root)).await?
}

async fn export(cache: &Path, key: &Path, paths: &[(&String, &PathInfo)]) -> Result<()> {
    let mut url = Url::from_directory_path(cache)
        .map_err(|()| anyhow::anyhow!("invalid scratch cache path"))?;
    url.query_pairs_mut()
        .append_pair("compression", "zstd")
        .append_pair(
            "secret-key",
            key.to_str().context("invalid scratch key path")?,
        );
    let mut child = nix()
        // Without a line per path in the build log; errors still print.
        .args([
            "copy",
            "--quiet",
            "--no-recursive",
            "--to",
            url.as_str(),
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .context("start native Nix binary cache export")?;
    let mut stdin = child.stdin.take().context("missing Nix export stdin")?;
    for (path, _) in paths {
        stdin.write_all(format!("{path}\n").as_bytes()).await?;
    }
    drop(stdin);
    let status = child.wait().await?;
    ensure!(
        status.success(),
        "native Nix binary cache export failed ({status})"
    );
    Ok(())
}

/// The generation's source archive at `destination`: `given` as it is, or
/// exported from the locked `source` tree.
async fn stage_source(given: Option<&Path>, destination: &Path, source: &Path) -> Result<()> {
    let Some(given) = given else {
        return export_source(destination, source).await;
    };
    let length = tokio::fs::copy(given, destination)
        .await
        .context("read the given source archive")?;
    ensure!(length > 0, "the given source archive is empty");
    ensure!(length <= MAX_SOURCE, SOURCE_TOO_LARGE);
    Ok(())
}

/// Pack the flake's source tree `source` into `destination` as `tar.zst`,
/// in this process: no tar or zstd needed.
pub(super) async fn export_source(destination: &Path, source: &Path) -> Result<()> {
    let destination = destination.to_owned();
    let source = source.to_owned();
    tokio::task::spawn_blocking(move || pack_tree(&source, &destination, MAX_SOURCE)).await?
}

const SOURCE_TOO_LARGE: &str = "flake source archive exceeds 256 MiB";

/// `source` packed as a deterministic GNU tar compressed with zstd (level
/// 3), as `tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner
/// --format=gnu --exclude=.git` packed it: entries in byte order within
/// each directory, depth first; modes kept; symlinks kept, never followed.
/// Top-level `result` and `result-*` symlinks are left out. Fails once the
/// compressed output passes `limit` bytes, while writing.
fn pack_tree(source: &Path, destination: &Path, limit: u64) -> Result<()> {
    let output = Bounded {
        inner: File::create(destination).context("create the flake source archive")?,
        written: 0,
        limit,
    };
    let encoder = zstd::stream::write::Encoder::new(output, 3).map_err(written)?;
    let mut builder = tar::Builder::new(encoder);
    add_directory(&mut builder, source, Path::new(""))?;
    let encoder = builder.into_inner().map_err(written)?;
    let mut output = encoder.finish().map_err(written)?;
    output.inner.flush().map_err(written)?;
    Ok(())
}

/// An I/O error while packing: the size bound's own message, else in
/// context.
fn written(error: io::Error) -> anyhow::Error {
    if error.kind() == io::ErrorKind::FileTooLarge {
        anyhow::anyhow!(SOURCE_TOO_LARGE)
    } else {
        anyhow::Error::new(error).context("pack the flake's source")
    }
}

/// A writer that fails once more than `limit` bytes would be written.
struct Bounded {
    inner: File,
    written: u64,
    limit: u64,
}

impl io::Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let total = self.written.saturating_add(bytes.len() as u64);
        if total > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                SOURCE_TOO_LARGE,
            ));
        }
        let count = self.inner.write(bytes)?;
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

type SourceBuilder = tar::Builder<zstd::stream::write::Encoder<'static, Bounded>>;

/// Add the entries of `base`/`relative` (a directory) to `builder`, then
/// each subdirectory's.
fn add_directory(builder: &mut SourceBuilder, base: &Path, relative: &Path) -> Result<()> {
    let directory = base.join(relative);
    let mut names = fs::read_dir(&directory)
        .with_context(|| format!("read {}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()
        .with_context(|| format!("read {}", directory.display()))?;
    names.sort();
    for name in names {
        if name == ".git" {
            continue;
        }
        let path = directory.join(&name);
        let entry = relative.join(&name);
        let metadata =
            fs::symlink_metadata(&path).with_context(|| format!("read {}", path.display()))?;
        let kind = metadata.file_type();
        if kind.is_symlink() {
            if relative.as_os_str().is_empty()
                && name
                    .to_str()
                    .is_some_and(|name| name == "result" || name.starts_with("result-"))
            {
                continue;
            }
            let target =
                fs::read_link(&path).with_context(|| format!("read {}", path.display()))?;
            let mut header = header(tar::EntryType::Symlink, 0o777, 0);
            builder
                .append_link(&mut header, &entry, &target)
                .map_err(written)?;
        } else if kind.is_dir() {
            let mut name = entry.clone().into_os_string();
            name.push("/");
            let mut header = header(tar::EntryType::Directory, mode(&metadata), 0);
            builder
                .append_data(&mut header, Path::new(&name), io::empty())
                .map_err(written)?;
            add_directory(builder, base, &entry)?;
        } else if kind.is_file() {
            let file = File::open(&path).with_context(|| format!("read {}", path.display()))?;
            let opened = file.metadata()?;
            ensure!(
                opened.is_file() && opened.len() == metadata.len(),
                "{} changed while it was packed",
                path.display()
            );
            let mut header = header(tar::EntryType::Regular, mode(&metadata), metadata.len());
            builder
                .append_data(&mut header, &entry, file.take(metadata.len()))
                .map_err(written)?;
        } else {
            anyhow::bail!(
                "{} is not a file, directory or symlink; the flake's source cannot hold it",
                path.display()
            );
        }
    }
    Ok(())
}

/// A GNU header with no owner, group or time.
fn header(kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(mode);
    header.set_size(size);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header
}

#[cfg(unix)]
fn mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode(metadata: &fs::Metadata) -> u32 {
    match (metadata.is_dir(), metadata.permissions().readonly()) {
        (true, _) => 0o755,
        (false, true) => 0o444,
        (false, false) => 0o644,
    }
}

async fn public_paths(
    client: &Client,
    cache: &Path,
    candidate: &Build,
) -> Result<BTreeSet<String>> {
    let (name, key) = PUBLIC_KEY
        .split_once(':')
        .context("invalid public Nix cache key")?;
    let key = VerifyingKey::from_bytes(
        &STANDARD
            .decode(key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid public Nix cache key"))?,
    )?;
    let mut results = stream::iter(
        candidate
            .closure
            .iter()
            .map(|(path, info)| check_public(client, (name, &key), path, info)),
    )
    .buffer_unordered(12);
    let mut public = BTreeSet::new();
    while let Some(record) = results.next().await {
        if let Some((path, hash, bytes)) = record {
            // Native Nix requires a narinfo for every reference when adding a
            // path to a binary cache. Seed only verified public narinfos and
            // package neither those metadata rows nor their archives.
            tokio::fs::write(cache.join(format!("{hash}.narinfo")), bytes).await?;
            public.insert(path.to_owned());
        }
    }
    Ok(public)
}

async fn check_public<'a>(
    client: &Client,
    (key_name, key): (&str, &VerifyingKey),
    path: &'a str,
    info: &PathInfo,
) -> Option<(&'a str, &'a str, Vec<u8>)> {
    let hash = store_basename(path)?.get(..32)?;
    let mut response = client
        .get(format!("https://cache.nixos.org/{hash}.narinfo"))
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    if response
        .content_length()
        .is_some_and(|length| length > MAX_NARINFO as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > MAX_NARINFO {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let fields = fields(text)?;
    if text
        .lines()
        .filter(|line| line.starts_with("StorePath:"))
        .count()
        != 1
        || fields.get("StorePath").copied() != Some(path)
        || fields.get("NarSize")?.parse::<u64>().ok()? != info.nar_size
    {
        return None;
    }
    let hash = STANDARD
        .decode(info.nar_hash.strip_prefix("sha256-")?)
        .ok()?;
    let nar_hash = format!("sha256:{}", nix32(&hash));
    if fields.get("NarHash").copied() != Some(&nar_hash) {
        return None;
    }
    let references: BTreeSet<_> = fields
        .get("References")
        .copied()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(|name| format!("/nix/store/{name}"))
        .collect();
    if references != info.references {
        return None;
    }
    let refs = references.into_iter().collect::<Vec<_>>().join(",");
    let message = format!("1;{path};{nar_hash};{};{refs}", info.nar_size);
    let signature_prefix = format!("Sig: {key_name}:");
    let signed = text
        .lines()
        .filter_map(|line| line.strip_prefix(&signature_prefix))
        .any(|signature| {
            STANDARD
                .decode(signature)
                .ok()
                .and_then(|sig| Signature::from_slice(&sig).ok())
                .is_some_and(|sig| key.verify_strict(message.as_bytes(), &sig).is_ok())
        });
    signed.then_some((path, store_basename(path)?.get(..32)?, bytes))
}

fn fields(text: &str) -> Option<BTreeMap<&str, &str>> {
    let mut fields = BTreeMap::new();
    for line in text.strip_suffix('\n')?.split('\n') {
        let (name, value) = line.split_once(": ")?;
        if name != "Sig" && fields.insert(name, value).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn nix32(bytes: &[u8]) -> String {
    let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
    (0..(bytes.len() * 8).div_ceil(5))
        .rev()
        .map(|digit| {
            let start = digit * 5;
            let index = start / 8;
            let shift = start % 8;
            let high = bytes.get(index + 1).copied().unwrap_or_default();
            let word = u16::from_le_bytes([bytes[index], high]);
            char::from(alphabet[usize::from((word >> shift) & 31)])
        })
        .collect()
}

fn pack(
    scratch: tempfile::TempDir,
    cache: &Path,
    source: &Path,
    paths: Vec<String>,
    root: String,
) -> Result<Archive> {
    let source_size = fs::metadata(source)?.len();
    let mut manifest = b"GHNUPL01".to_vec();
    manifest.extend_from_slice(&u32::try_from(paths.len())?.to_be_bytes());
    manifest.extend_from_slice(&source_size.to_be_bytes());
    let mut nars = Vec::with_capacity(paths.len());
    let mut wire = 0_u64;
    for path in paths {
        let hash = &store_basename(&path).context("invalid store path")?[..32];
        let raw = fs::read(cache.join(format!("{hash}.narinfo"))).context("read native narinfo")?;
        ensure!(raw.len() <= MAX_NARINFO, "native narinfo exceeds 64 KiB");
        let metadata = fields(std::str::from_utf8(&raw)?).context("invalid native narinfo")?;
        ensure!(
            metadata.get("StorePath").copied() == Some(&path),
            "native narinfo refers to a different path"
        );
        let url = *metadata
            .get("URL")
            .context("native narinfo has no archive URL")?;
        let basename = url
            .strip_prefix("nar/")
            .and_then(|url| url.strip_suffix(".nar.zst"))
            .context("native cache did not export zstd")?;
        ensure!(
            basename.len() == 52
                && basename
                    .bytes()
                    .all(|byte| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&byte)),
            "invalid native NAR hash"
        );
        let nar = cache.join(url);
        let length = fs::metadata(&nar)?.len();
        ensure!(
            metadata
                .get("FileSize")
                .and_then(|size| size.parse::<u64>().ok())
                == Some(length)
                && length > 0
                && length < 4 * 1024 * 1024 * 1024,
            "invalid native NAR size"
        );
        wire = wire.checked_add(length).context("NAR size overflow")?;
        ensure!(
            wire <= MAX_PRIVATE,
            "compressed private closure exceeds 8 GiB"
        );
        manifest.push(1);
        manifest.extend_from_slice(&u32::try_from(raw.len())?.to_be_bytes());
        manifest.extend_from_slice(&raw);
        ensure!(
            manifest.len() <= MAX_MANIFEST,
            "generation upload manifest exceeds 32 MiB"
        );
        nars.push(nar);
    }
    let file = scratch.path().join("generation.ghnupl");
    let mut output = io::BufWriter::new(File::create(&file)?);
    output.write_all(&u32::try_from(manifest.len())?.to_be_bytes())?;
    output.write_all(&manifest)?;
    for nar in nars {
        io::copy(&mut File::open(nar)?, &mut output)?;
    }
    let mut source = File::open(source)?;
    let mut source_hash = Sha256::new();
    let mut bytes = vec![0_u8; 64 * 1024];
    loop {
        let count = source.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        source_hash.update(&bytes[..count]);
        output.write_all(&bytes[..count])?;
    }
    output.flush()?;
    Ok(Archive {
        manifest_sha256: format!("{:x}", Sha256::digest(&manifest)),
        source_sha256: format!("{:x}", source_hash.finalize()),
        file,
        root,
        _scratch: Some(scratch),
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The entries of the `tar.zst` at `archive`: path, kind, mode, link
    /// target; owner, group and time are checked to be zero.
    #[cfg(unix)]
    pub(in crate::nixos) fn listed(archive: &Path) -> Vec<(String, char, u32, String)> {
        let decoder = zstd::stream::read::Decoder::new(File::open(archive).unwrap()).unwrap();
        let mut archive = tar::Archive::new(decoder);
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let header = entry.header();
                assert_eq!(header.mtime().unwrap(), 0);
                assert_eq!((header.uid().unwrap(), header.gid().unwrap()), (0, 0));
                assert_eq!(header.username_bytes().unwrap_or_default(), b"");
                assert_eq!(header.groupname_bytes().unwrap_or_default(), b"");
                assert!(header.as_gnu().is_some(), "a GNU header");
                let kind = match header.entry_type() {
                    tar::EntryType::Regular => 'f',
                    tar::EntryType::Directory => 'd',
                    tar::EntryType::Symlink => 'l',
                    other => panic!("unexpected entry {other:?}"),
                };
                let target = entry
                    .link_name()
                    .unwrap()
                    .map(|target| target.to_string_lossy().into_owned())
                    .unwrap_or_default();
                (
                    entry.path().unwrap().to_string_lossy().into_owned(),
                    kind,
                    header.mode().unwrap(),
                    target,
                )
            })
            .collect()
    }

    /// A source tree with what the packer keeps and what it leaves out.
    #[cfg(unix)]
    fn tree() -> tempfile::TempDir {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        let file = |path: &str, contents: &str, mode: u32| {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        file("flake.nix", "{ outputs = _: { }; }\n", 0o644);
        file("a/b", "b", 0o444);
        file("a-c", "c", 0o644);
        file("bin/run", "#!/bin/sh\n", 0o755);
        file(".git/config", "[core]\n", 0o644);
        file("sub/.git", "gitdir: ../.git\n", 0o644);
        file(&format!("long/{}", "n".repeat(120)), "long", 0o644);
        for directory in ["a", "bin", "long", "sub"] {
            fs::set_permissions(root.join(directory), fs::Permissions::from_mode(0o755)).unwrap();
        }
        symlink(
            "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-system",
            root.join("result"),
        )
        .unwrap();
        symlink(
            "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-doc",
            root.join("result-doc"),
        )
        .unwrap();
        // Only a top-level result link is a build's.
        symlink("../flake.nix", root.join("sub/result")).unwrap();
        symlink("/etc/passwd", root.join("link")).unwrap();
        tree
    }

    #[cfg(unix)]
    #[test]
    fn a_source_packs_the_same_bytes_in_order_without_git_or_results() -> Result<()> {
        let tree = tree();
        let out = tempfile::tempdir()?;
        let first = out.path().join("first.tar.zst");
        pack_tree(tree.path(), &first, MAX_SOURCE)?;
        // Another mtime changes nothing.
        let flake = File::options()
            .write(true)
            .open(tree.path().join("flake.nix"))?;
        flake.set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000))?;
        let second = out.path().join("second.tar.zst");
        pack_tree(tree.path(), &second, MAX_SOURCE)?;
        assert_eq!(fs::read(&first)?, fs::read(&second)?);
        let long = format!("long/{}", "n".repeat(120));
        let entry =
            |path: &str, kind, mode, target: &str| (path.to_owned(), kind, mode, target.to_owned());
        assert_eq!(
            listed(&first),
            [
                entry("a/", 'd', 0o755, ""),
                entry("a/b", 'f', 0o444, ""),
                entry("a-c", 'f', 0o644, ""),
                entry("bin/", 'd', 0o755, ""),
                entry("bin/run", 'f', 0o755, ""),
                entry("flake.nix", 'f', 0o644, ""),
                entry("link", 'l', 0o777, "/etc/passwd"),
                entry("long/", 'd', 0o755, ""),
                entry(&long, 'f', 0o644, ""),
                entry("sub/", 'd', 0o755, ""),
                entry("sub/result", 'l', 0o777, "../flake.nix"),
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_source_with_a_socket_is_refused() {
        let tree = tempfile::tempdir().unwrap();
        fs::write(tree.path().join("flake.nix"), "{}").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(tree.path().join("socket")).unwrap();
        let out = tempfile::tempdir().unwrap();
        let error = pack_tree(tree.path(), &out.path().join("s.tar.zst"), MAX_SOURCE)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("socket is not a file, directory or symlink"),
            "{error}"
        );
    }

    #[test]
    fn the_size_bound_stops_the_pack_while_it_writes() {
        let tree = tempfile::tempdir().unwrap();
        // Bytes zstd cannot shrink.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let noise: Vec<u8> = (0..4 * 1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        fs::write(tree.path().join("noise"), &noise).unwrap();
        let out = tempfile::tempdir().unwrap();
        let destination = out.path().join("big.tar.zst");
        let limit = 256 * 1024;
        let error = pack_tree(tree.path(), &destination, limit).unwrap_err();
        assert_eq!(error.to_string(), SOURCE_TOO_LARGE);
        assert!(fs::metadata(&destination).unwrap().len() <= limit);
        // The same source within its bound.
        pack_tree(tree.path(), &destination, MAX_SOURCE).unwrap();
    }

    /// The builder unpacks the source with GNU tar and zstd
    /// (`builder::build_source`): the same tree comes out.
    #[cfg(unix)]
    #[tokio::test]
    async fn gnu_tar_unpacks_a_packed_source_to_the_same_tree() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        fn walk(root: &Path, relative: &Path, into: &mut Vec<(PathBuf, u32, Vec<u8>)>) {
            let mut names: Vec<_> = fs::read_dir(root.join(relative))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            for name in names {
                let entry = relative.join(&name);
                let path = root.join(&entry);
                let metadata = fs::symlink_metadata(&path).unwrap();
                let mode = metadata.permissions().mode();
                if metadata.is_symlink() {
                    let target = fs::read_link(&path).unwrap();
                    into.push((entry, 0, target.into_os_string().into_encoded_bytes()));
                } else if metadata.is_dir() {
                    into.push((entry.clone(), mode & 0o7777, Vec::new()));
                    walk(root, &entry, into);
                } else {
                    into.push((entry, mode & 0o7777, fs::read(&path).unwrap()));
                }
            }
        }
        let tree = tree();
        let out = tempfile::tempdir()?;
        let archive = out.path().join("source.tar.zst");
        export_source(&archive, tree.path()).await?;
        let unpacked = out.path().join("tree");
        fs::create_dir(&unpacked)?;
        super::super::build::run(
            tokio::process::Command::new("tar")
                .args(["--zstd", "--no-same-owner", "-xf"])
                .arg(&archive)
                .arg("-C")
                .arg(&unpacked),
            "tar",
        )
        .await?;
        let (mut expected, mut found) = (Vec::new(), Vec::new());
        walk(tree.path(), Path::new(""), &mut expected);
        walk(&unpacked, Path::new(""), &mut found);
        expected.retain(|(path, _, _)| {
            !path.components().any(|part| part.as_os_str() == ".git")
                && !["result", "result-doc"].contains(&path.to_str().unwrap())
        });
        assert_eq!(found, expected);
        Ok(())
    }

    #[test]
    fn a_busy_location_is_waited_for_without_using_attempts() {
        let start = Instant::now();
        let mut retries = Retries::new(start);
        let busy = Some(Duration::from_secs(30));
        // Ten minutes of 30-second waits for the account's other uploads.
        for wait in 0..20 {
            let now = start + Duration::from_secs(30 * wait);
            assert_eq!(retries.after(busy, now), busy, "wait {wait}");
        }
        // Past the wait the busy answers count as failed attempts.
        let late = start + BUSY_WAIT;
        assert_eq!(retries.after(busy, late), Some(Duration::from_secs(1)));
        assert_eq!(retries.after(None, late), Some(Duration::from_secs(2)));
        assert_eq!(retries.after(None, late), None);
    }

    #[test]
    fn an_accepted_upload_prefers_202_and_takes_it() -> Result<()> {
        let generation = Uuid::now_v7();
        let root = "/nix/store/00000000000000000000000000000000-root";
        let grant = Grant {
            url: format!("https://cache.example/v1/nix/uploads/{generation}"),
            token: Zeroizing::new("token".into()),
            expires_at: u64::MAX,
        };
        let client = Client::new();
        let url = https_url(&grant.url)?;
        let preferred = put_request(&client, url.clone(), &grant, 9, true).build()?;
        assert_eq!(preferred.headers()["prefer"], "respond-async");
        let plain = put_request(&client, url, &grant, 9, false).build()?;
        assert!(!plain.headers().contains_key("prefer"));

        // A 202 counts only when the upload preferred it.
        assert!(answers(StatusCode::ACCEPTED, true));
        assert!(!answers(StatusCode::ACCEPTED, false));
        assert!(answers(StatusCode::OK, false));
        let accepted =
            serde_json::json!({"generation_id": generation, "state": "accepted"}).to_string();
        assert_eq!(
            received(StatusCode::ACCEPTED, accepted.as_bytes(), generation, root),
            Sent::Accepted
        );
        let other =
            serde_json::json!({"generation_id": Uuid::now_v7(), "state": "accepted"}).to_string();
        assert_eq!(
            received(StatusCode::ACCEPTED, other.as_bytes(), generation, root),
            Sent::Unknown
        );

        // A kept-alive answer's spaces come before the receipt.
        let receipt = format!(
            "   {}",
            serde_json::json!({"generation_id": generation, "root_path": root, "account_id": Uuid::nil()})
        );
        assert_eq!(
            received(StatusCode::OK, receipt.as_bytes(), generation, root),
            Sent::Published
        );
        // A failure there leaves the outcome unknown.
        assert_eq!(
            received(
                StatusCode::OK,
                b"     {\"code\":\"invalid_archive\"}",
                generation,
                root
            ),
            Sent::Unknown
        );
        Ok(())
    }

    #[test]
    fn retry_after_is_bounded() {
        let headers = |value: Option<&'static str>| {
            let mut headers = header::HeaderMap::new();
            if let Some(value) = value {
                headers.insert(header::RETRY_AFTER, header::HeaderValue::from_static(value));
            }
            headers
        };
        for (value, seconds) in [
            (Some("30"), 30),
            (Some("0"), 1),
            (Some("3600"), 60),
            (Some("soon"), 30),
            (None, 30),
        ] {
            assert_eq!(
                retry_after(&headers(value)),
                Duration::from_secs(seconds),
                "{value:?}"
            );
        }
        // The location may receive for two hours after the grant expires.
        assert!(PUT_TIMEOUT > Duration::from_hours(2));
    }

    #[tokio::test]
    async fn a_given_source_keeps_its_bytes_and_its_digest() -> Result<()> {
        let given_dir = tempfile::tempdir()?;
        let given = given_dir.path().join("source.tar.zst");
        let bytes: Vec<u8> = (0..70_000_u32).map(|index| (index % 253) as u8).collect();
        fs::write(&given, &bytes)?;
        let scratch = tempfile::tempdir()?;
        let cache = scratch.path().join("cache");
        fs::create_dir(&cache)?;
        let staged = scratch.path().join("source.tar.zst");
        stage_source(Some(&given), &staged, Path::new("/nonexistent")).await?;
        let root = "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-system".to_owned();
        let archive = pack(scratch, &cache, &staged, Vec::new(), root.clone())?;
        assert_eq!(
            archive.source_sha256,
            format!("{:x}", Sha256::digest(&bytes))
        );
        let packed = fs::read(&archive.file)?;
        assert!(
            packed.ends_with(&bytes),
            "the source bytes are the archive's tail"
        );
        // Kept in a directory and opened again, the figures are the same.
        let out = tempfile::tempdir()?;
        let figures = archive.persist(out.path())?;
        assert_eq!(figures.root_path, root);
        let opened = Archive::open(out.path())?;
        assert_eq!(opened.figures(), figures);
        assert_eq!(fs::read(&opened.file)?, packed);
        Ok(())
    }

    #[test]
    fn nix32_matches_native_path_info_and_narinfo() {
        let sri = "U7b3jkqghFJKf6Ds1Sf1eRkEw+vHoGW8etwddO6UF4k=";
        let expected = "128pjkp787fwgay6b867xg1h86brylkxbv50gx5551509a7ggdjk";
        assert_eq!(nix32(&STANDARD.decode(sri).unwrap()), expected);
    }
}

#[cfg(test)]
mod native_tests {
    use tokio::process::Command;

    use super::*;
    use crate::nixos::build;

    #[tokio::test]
    #[ignore = "requires a disposable Git flake whose configuration Nix builds, in GHOSTRACK_NIX_FIXTURE"]
    async fn a_locked_git_build_and_its_archive_use_the_same_source() -> Result<()> {
        let flake = PathBuf::from(
            std::env::var_os("GHOSTRACK_NIX_FIXTURE")
                .context("set GHOSTRACK_NIX_FIXTURE to the disposable Git flake")?,
        );
        let revision = build::run(
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&flake),
            "read fixture commit",
        )
        .await?;
        let revision = std::str::from_utf8(&revision)?.trim();
        let candidate = build::local(build::lock(&flake).await?, "proof").await?;
        assert_eq!(candidate.revision.as_deref(), Some(revision));
        let root = Path::new(&candidate.root);
        assert_eq!(fs::read_to_string(root.join("revision"))?, revision);
        assert_eq!(
            fs::read_to_string(root.join("source"))?,
            candidate.source.to_str().unwrap()
        );
        assert_eq!(fs::read_to_string(root.join("rev-count"))?, "1");

        let scratch = tempfile::tempdir()?;
        let archive = scratch.path().join("source.tar.zst");
        export_source(&archive, &candidate.source).await?;
        let archived = build::run(
            Command::new("tar")
                .arg("--zstd")
                .arg("-xOf")
                .arg(&archive)
                .arg("flake.nix"),
            "read archived fixture source",
        )
        .await?;
        assert_eq!(archived, fs::read(flake.join("flake.nix"))?);
        assert_eq!(archived, fs::read(candidate.source.join("flake.nix"))?);

        let dirty = scratch.path().join("dirty");
        build::run(
            Command::new("git")
                .args(["clone", "--quiet", "--no-local"])
                .arg(&flake)
                .arg(&dirty),
            "clone disposable dirty fixture",
        )
        .await?;
        fs::write(dirty.join("tracked.txt"), "edited")?;
        let error = build::lock(&dirty)
            .await
            .err()
            .context("dirty Git source was accepted")?;
        assert!(
            error.to_string().contains("commit its changes"),
            "{error:#}"
        );
        Ok(())
    }
}
