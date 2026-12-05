//! The CIDs upstream `rad-artifact cid` 0.23.3 computed for inputs written
//! here (`fixtures/rad-artifact-0.23.3.txt`): an empty file, 1 MiB, one
//! BLAKE3 chunk group and a byte, and a directory with nested directories,
//! a symlink (skipped), an empty directory and names whose byte order
//! differs from a case-insensitive one, non-ASCII UTF-8 among them.
//! Unix only: the tree holds a symlink.
#![cfg(unix)]

use std::fs;
use std::path::Path;

use ghostrack_artifact_cid::{Kind, compute};

const FIXTURE: &str = include_str!("fixtures/rad-artifact-0.23.3.txt");

fn write(root: &Path, name: &str, bytes: &[u8]) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// The inputs, as written for upstream.
fn inputs(root: &Path) {
    write(root, "empty.bin", b"");
    let mib: Vec<u8> = (0..1_u32 << 20)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    write(root, "mib.bin", &mib);
    let chunk: Vec<u8> = (0..=16 * 1024_u32)
        .map(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
        .collect();
    write(root, "chunk.bin", &chunk);
    for (name, bytes) in [
        ("B.txt", &b"upper b"[..]),
        ("a.txt", b"lower a"),
        ("_under", b"underscore"),
        ("empty", b""),
        ("sub/alpha", b"alpha"),
        ("sub/Zeta", b"zeta"),
        ("sub/inner/deep.txt", b"deep"),
        ("z/\u{fc}.bin", b"u umlaut"),
        ("\u{e9}.txt", b"e acute"),
    ] {
        write(&root.join("tree"), name, bytes);
    }
    fs::create_dir_all(root.join("tree/void")).unwrap();
    std::os::unix::fs::symlink("a.txt", root.join("tree/link")).unwrap();
}

#[test]
fn cids_match_upstream_rad_artifact() {
    let dir = tempfile::tempdir().unwrap();
    inputs(dir.path());
    let mut checked = 0;
    for line in FIXTURE.lines().filter(|line| !line.starts_with('#')) {
        let (name, expected) = line.split_once(' ').unwrap();
        let artifact = compute(&dir.path().join(name)).unwrap();
        assert_eq!(artifact.cid, expected, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 4);
    let tree = compute(&dir.path().join("tree")).unwrap();
    assert_eq!(tree.kind, Kind::Collection);
    let names: Vec<&str> = tree
        .members
        .iter()
        .map(|(name, ..)| name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "B.txt",
            "_under",
            "a.txt",
            "empty",
            "sub/Zeta",
            "sub/alpha",
            "sub/inner/deep.txt",
            "z/\u{fc}.bin",
            "\u{e9}.txt"
        ]
    );
    assert_eq!(tree.bytes, 7 + 7 + 10 + 5 + 4 + 4 + 8 + 7);
}

/// Upstream's own golden collection (radicle-artifact-core 0.23.3).
#[test]
fn the_upstream_crates_golden_collection() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("hello.txt", &b"hello"[..]),
        ("sub/world.txt", b"world"),
        ("file with spaces.txt", b"spaces matter"),
        (".hidden", b"hidden file"),
        ("empty.txt", b""),
        ("archive.tar.gz", b"multi-extension"),
        ("a.txt", b"a-root"),
        ("a/b.txt", b"a-subdir"),
        ("sub2/other.txt", b"sibling dir"),
        ("deep/nested/path/file.txt", b"deeply nested"),
    ] {
        write(dir.path(), name, bytes);
    }
    assert_eq!(
        compute(dir.path()).unwrap().cid,
        "bagaachraxw5bpahcjbvb23lan2bmgueuuidupwxy6zhmibu7g4672o7snypa"
    );
}
