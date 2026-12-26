//! Radicle Artifact CIDs (item 360a), computed as upstream `rad-artifact`
//! 0.23.3 computes them but without its `radicle` crate.
//!
//! - A blob's CID is `CIDv1`, codec `raw` (0x55), multihash BLAKE3 (0x1e, 32
//!   bytes) of the file's bytes.
//! - A directory is an iroh collection: a metadata blob (`CollectionV0.`
//!   and the members' names, postcard-encoded) and a `HashSeq` root, the
//!   metadata blob's hash followed by each member's. Its CID is `CIDv1`,
//!   codec `blake3-hashseq` (0x80), multihash BLAKE3 of the root.
//! - The members are the directory's regular files, symlinks skipped,
//!   named by their path relative to the directory joined with `/`, and
//!   sorted byte-wise.
//!
//! The text form is upstream's: `b` and lower-case base32 without padding.
//! The artifact node cross-checks the collection encoding against
//! iroh-blobs' own `Collection`, and `tests/golden.rs` against CIDs that
//! upstream's CLI computed.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// An artifact's kind: one blob or a collection (a directory).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Blob,
    Collection,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Collection => "collection",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "blob" => Some(Self::Blob),
            "collection" => Some(Self::Collection),
            _ => None,
        }
    }
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// `CIDv1`, raw (0x55), BLAKE3 (0x1e), 32 bytes.
const BLOB_HEADER: [u8; 4] = [0x01, 0x55, 0x1e, 0x20];
/// `CIDv1`, `blake3-hashseq` (0x80 as a varint), BLAKE3, 32 bytes.
const COLLECTION_HEADER: [u8; 5] = [0x01, 0x80, 0x01, 0x1e, 0x20];
/// The header of an iroh collection's metadata blob.
pub const COLLECTION_META_HEADER: &[u8; 13] = b"CollectionV0.";

/// The kind and BLAKE3 digest of a CID in its canonical text form, or none
/// for any other text.
pub fn parse(text: &str) -> Option<(Kind, [u8; 32])> {
    let encoded = text.strip_prefix('b')?;
    if encoded.len() > 120 {
        return None;
    }
    let mut bytes = Vec::with_capacity(encoded.len() * 5 / 8);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in encoded.bytes() {
        let value = u32::try_from(BASE32.iter().position(|&c| c == byte)?).ok()?;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
    }
    // Canonical: the leftover bits are zero padding of less than a byte.
    if bits >= 5 || buffer & ((1 << bits) - 1) != 0 {
        return None;
    }
    let (kind, digest) = match bytes.strip_prefix(&BLOB_HEADER[..]) {
        Some(digest) => (Kind::Blob, digest),
        None => (
            Kind::Collection,
            bytes.strip_prefix(&COLLECTION_HEADER[..])?,
        ),
    };
    Some((kind, digest.try_into().ok()?))
}

/// The CID of `kind` over a BLAKE3 digest, in its canonical text form.
pub fn text(kind: Kind, digest: &[u8; 32]) -> String {
    let mut bytes = match kind {
        Kind::Blob => BLOB_HEADER.to_vec(),
        Kind::Collection => COLLECTION_HEADER.to_vec(),
    };
    bytes.extend_from_slice(digest);
    format!("b{}", base32(&bytes))
}

/// `bytes` in RFC 4648 base32, lower case and without padding: a CID's text
/// after its `b`, and the host of a `radiroh://` URL.
pub fn base32(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    text
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = u8::try_from(value & 0x7f).unwrap_or_default();
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// A collection's members, in canonical order: names sorted byte-wise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collection {
    members: Vec<(String, [u8; 32])>,
}

impl Collection {
    /// The collection of `members`, sorted by name. Names must be distinct.
    pub fn new(mut members: Vec<(String, [u8; 32])>) -> Self {
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Self { members }
    }

    pub fn members(&self) -> &[(String, [u8; 32])] {
        &self.members
    }

    /// The metadata blob: `CollectionV0.` and the names as postcard encodes
    /// a `Vec<String>` (a varint count, then each a varint length and the
    /// UTF-8 bytes).
    pub fn meta(&self) -> Vec<u8> {
        let mut out = COLLECTION_META_HEADER.to_vec();
        varint(&mut out, self.members.len() as u64);
        for (name, _) in &self.members {
            varint(&mut out, name.len() as u64);
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    /// The `HashSeq` root blob: the metadata blob's hash, then each member's.
    pub fn hash_seq(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * (self.members.len() + 1));
        out.extend_from_slice(blake3::hash(&self.meta()).as_bytes());
        for (_, hash) in &self.members {
            out.extend_from_slice(hash);
        }
        out
    }

    /// The root's BLAKE3 digest.
    pub fn root(&self) -> [u8; 32] {
        *blake3::hash(&self.hash_seq()).as_bytes()
    }

    /// The collection's CID.
    pub fn cid(&self) -> String {
        text(Kind::Collection, &self.root())
    }

    /// The sum of the members' sizes is the caller's: the hashes do not
    /// carry them.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// The names a collection's metadata blob holds, or none when it is not
/// one ([`Collection::meta`]'s encoding).
pub fn parse_meta(meta: &[u8]) -> Option<Vec<String>> {
    fn varint(bytes: &mut &[u8]) -> Option<u64> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = bytes.split_first()?;
            *bytes = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    let mut rest = meta.strip_prefix(&COLLECTION_META_HEADER[..])?;
    let count = usize::try_from(varint(&mut rest)?).ok()?;
    let mut names = Vec::with_capacity(count.min(rest.len()));
    for _ in 0..count {
        let length = usize::try_from(varint(&mut rest)?).ok()?;
        if length > rest.len() {
            return None;
        }
        let (name, tail) = rest.split_at(length);
        names.push(String::from_utf8(name.to_vec()).ok()?);
        rest = tail;
    }
    rest.is_empty().then_some(names)
}

/// Whether `name` is a member name as the canonical walk makes one:
/// relative, its parts joined with single `/`, none empty, `.` or `..`, and
/// no NUL.
pub fn valid_member_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('\0')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// The BLAKE3 digest and length of everything `reader` yields.
///
/// # Errors
/// A read failure.
pub fn digest_reader(mut reader: impl io::Read) -> io::Result<([u8; 32], u64)> {
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut length = 0_u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok((*hasher.finalize().as_bytes(), length));
        }
        hasher.update(&buffer[..read]);
        length += read as u64;
    }
}

/// The BLAKE3 digest and length of a file.
///
/// # Errors
/// The file cannot be read.
pub fn digest_file(path: &Path) -> io::Result<([u8; 32], u64)> {
    digest_reader(io::BufReader::new(fs::File::open(path)?))
}

/// The directory's members as the canonical walk finds them: every regular
/// file below it, symlinks and other kinds skipped, by name.
///
/// # Errors
/// A directory that cannot be read, or a name that is not UTF-8.
pub fn canonical_walk(dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    let mut pending = vec![(String::new(), dir.to_path_buf())];
    while let Some((prefix, path)) = pending.pop() {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name().into_string().map_err(|name| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the name {} is not UTF-8", name.display()),
                )
            })?;
            let joined = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push((joined, entry.path()));
            } else if kind.is_file() {
                found.push((joined, entry.path()));
            }
        }
    }
    found.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(found)
}

/// An artifact on disk, as a CID names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub kind: Kind,
    pub cid: String,
    /// The content bytes: a file's length, or the sum of the members'.
    pub bytes: u64,
    /// A collection's members; empty for a blob.
    pub members: Vec<(String, PathBuf, u64)>,
}

/// The CID of a file (a blob) or a directory (a collection).
///
/// # Errors
/// A path that cannot be read, or a directory with a name that is not
/// UTF-8.
pub fn compute(path: &Path) -> io::Result<Artifact> {
    if fs::metadata(path)?.is_dir() {
        let mut members = Vec::new();
        let mut hashes = Vec::new();
        let mut bytes = 0_u64;
        for (name, file) in canonical_walk(path)? {
            let (digest, length) = digest_file(&file)?;
            bytes = bytes.saturating_add(length);
            hashes.push((name.clone(), digest));
            members.push((name, file, length));
        }
        Ok(Artifact {
            kind: Kind::Collection,
            cid: Collection::new(hashes).cid(),
            bytes,
            members,
        })
    } else {
        let (digest, bytes) = digest_file(path)?;
        Ok(Artifact {
            kind: Kind::Blob,
            cid: text(Kind::Blob, &digest),
            bytes,
            members: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cids_parse_only_in_their_canonical_form() {
        // Upstream's golden collection CID (radicle-artifact-core 0.23.3).
        let collection = "bagaachraxw5bpahcjbvb23lan2bmgueuuidupwxy6zhmibu7g4672o7snypa";
        let (kind, digest) = parse(collection).unwrap();
        assert_eq!(kind, Kind::Collection);
        assert_eq!(text(kind, &digest), collection);
        let blob = text(Kind::Blob, &[7; 32]);
        assert!(blob.starts_with("bafkr4"));
        assert_eq!(parse(&blob), Some((Kind::Blob, [7; 32])));
        for wrong in [
            "",
            "b",
            "Bafkr4",
            &blob.to_uppercase(),
            &blob[..blob.len() - 1],
            &format!("{blob}a"),
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        ] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn member_names_are_relative_and_plain() {
        for good in ["a", "a/b", ".hidden", "a b/c.txt", "\u{e9}"] {
            assert!(valid_member_name(good), "{good}");
        }
        for bad in ["", "/a", "a/", "a//b", "./a", "a/../b", "..", "a\0b"] {
            assert!(!valid_member_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_metadata_blob_is_postcard_of_the_names() {
        let collection = Collection::new(vec![("b".into(), [2; 32]), ("a".into(), [1; 32])]);
        assert_eq!(collection.meta(), b"CollectionV0.\x02\x01a\x01b".to_vec());
        let long = "x".repeat(200);
        let collection = Collection::new(vec![(long.clone(), [1; 32])]);
        let mut expected = b"CollectionV0.\x01\xc8\x01".to_vec();
        expected.extend_from_slice(long.as_bytes());
        assert_eq!(collection.meta(), expected);
        let seq = collection.hash_seq();
        assert_eq!(seq.len(), 64);
        assert_eq!(&seq[32..], &[1; 32]);
        assert_eq!(parse_meta(&collection.meta()), Some(vec![long]));
        assert_eq!(parse_meta(b"CollectionV0.\x02\x01a"), None);
        assert_eq!(parse_meta(b"CollectionV1.\x00"), None);
        assert_eq!(parse_meta(b"CollectionV0.\x00"), Some(Vec::new()));
    }
}
