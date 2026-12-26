use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use clap::Parser as _;

use super::*;

const FIXTURE: &str =
    include_str!("../../crates/artifact-cid/tests/fixtures/rad-artifact-0.23.3.txt");

/// A temporary directory with no symlink above it: the walk refuses one,
/// and macOS keeps its temporary directories under `/var`, a symlink.
fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn write(root: &Path, name: &str, bytes: &[u8]) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// The golden inputs, as `crates/artifact-cid/tests/golden.rs` writes them
/// for upstream's CIDs.
fn golden_inputs(root: &Path) {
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

fn expected() -> Vec<(&'static str, &'static str)> {
    FIXTURE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split_once(' ').unwrap())
        .collect()
}

fn manifest(entries: &[(&str, &str)]) -> Vec<Declared> {
    entries
        .iter()
        .map(|(name, path)| Declared {
            name: (*name).to_owned(),
            path: (*path).to_owned(),
        })
        .collect()
}

#[test]
fn scan_computes_upstreams_cids_and_skips_symlinks_inside_collections() {
    let dir = tempdir();
    golden_inputs(dir.path());
    let expected = expected();
    let declared: Vec<(&str, &str)> = expected.iter().map(|(path, _)| (*path, *path)).collect();
    let scanned = scan(
        &Source::Manifest(dir.path().to_owned(), manifest(&declared)),
        None,
    )
    .unwrap();
    assert_eq!(scanned.len(), 4);
    for (scanned, (path, cid)) in scanned.iter().zip(&expected) {
        assert_eq!(scanned.path, *path);
        assert_eq!(scanned.cid.as_deref(), Some(*cid), "{path}");
    }
    let tree = &scanned[3];
    assert_eq!(tree.kind, Kind::Collection);
    // The symlink and the empty directory are not members.
    assert_eq!(tree.files, 9);
    assert_eq!(tree.bytes, 7 + 7 + 10 + 5 + 4 + 4 + 8 + 7);
    assert_eq!(scanned[1].kind, Kind::Blob);
    assert_eq!((scanned[1].bytes, scanned[1].files), (1 << 20, 1));
    // The same through a directory of artifacts: one per entry, by name.
    let scanned = scan(&Source::Directory(dir.path().to_owned()), None).unwrap();
    let mut by_name: Vec<(String, Option<String>)> = scanned
        .into_iter()
        .map(|scanned| (scanned.name, scanned.cid))
        .collect();
    by_name.sort();
    let mut wanted: Vec<(String, Option<String>)> = expected
        .iter()
        .map(|(name, cid)| ((*name).to_owned(), Some((*cid).to_owned())))
        .collect();
    wanted.sort();
    assert_eq!(by_name, wanted);
}

#[test]
fn symlinks_are_refused_at_the_top_and_above() {
    let dir = tempdir();
    write(dir.path(), "src/real/tool", b"tool");
    let outside = dir.path().join("outside");
    write(&outside, "secret", b"secret");
    std::os::unix::fs::symlink(&outside, dir.path().join("src/escape")).unwrap();
    std::os::unix::fs::symlink("real/tool", dir.path().join("src/link")).unwrap();
    let root = dir.path().join("src");
    for (path, wanted) in [
        ("link", "is a symlink"),
        ("escape", "is a symlink"),
        ("escape/secret", "is a symlink"),
        ("missing", "does not exist"),
    ] {
        let error = scan(
            &Source::Manifest(root.clone(), manifest(&[("a", path)])),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains(wanted), "{path}: {error}");
    }
    // A root reached through a symlink is refused too.
    std::os::unix::fs::symlink(&root, dir.path().join("root-link")).unwrap();
    let error = scan(
        &Source::Manifest(
            dir.path().join("root-link"),
            manifest(&[("a", "real/tool")]),
        ),
        None,
    )
    .unwrap_err();
    assert!(error.to_string().contains("symlink"), "{error}");
    let ok = scan(
        &Source::Manifest(root.clone(), manifest(&[("tool", "real/tool")])),
        None,
    )
    .unwrap();
    assert_eq!(ok[0].bytes, 4);
    // In an artifacts directory, a symlink entry is refused by name.
    let artifacts = dir.path().join("artifacts");
    write(&artifacts, "ok.bin", b"ok");
    std::os::unix::fs::symlink(&outside, artifacts.join("evil")).unwrap();
    let error = scan(&Source::Directory(artifacts.clone()), None).unwrap_err();
    assert_eq!(error.to_string(), "evil is a symlink");
    fs::remove_file(artifacts.join("evil")).unwrap();
    assert_eq!(
        scan(&Source::Directory(artifacts), None).unwrap()[0].name,
        "ok.bin"
    );
    // An empty artifacts directory has no artifacts.
    let empty = dir.path().join("none");
    fs::create_dir(&empty).unwrap();
    assert!(scan(&Source::Directory(empty), None).unwrap().is_empty());
    assert!(
        scan(&Source::Directory(dir.path().join("gone")), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn past_a_limit_only_sizes_are_listed() {
    let dir = tempdir();
    write(dir.path(), "a.bin", &[1; 100]);
    write(dir.path(), "b.bin", &[2; 100]);
    let declared = manifest(&[("a", "a.bin"), ("b", "b.bin")]);
    let scanned = scan(
        &Source::Manifest(dir.path().to_owned(), declared.clone()),
        Some(150),
    )
    .unwrap();
    assert!(scanned.iter().all(|scanned| scanned.cid.is_none()));
    assert_eq!(scanned[1].bytes, 100);
    let scanned = scan(
        &Source::Manifest(dir.path().to_owned(), declared),
        Some(200),
    )
    .unwrap();
    assert!(scanned.iter().all(|scanned| scanned.cid.is_some()));
}

#[test]
fn a_directory_of_too_many_artifacts_is_refused_before_listing_them() {
    let dir = tempdir();
    for n in 0..=MAX_ARTIFACTS {
        write(dir.path(), &format!("{n:0>200}"), b"x");
    }
    let error = scan(&Source::Directory(dir.path().to_owned()), None).unwrap_err();
    assert_eq!(error.to_string(), "more than 256 artifacts");
}

#[test]
fn a_collections_tar_is_what_tar_reads_and_as_long_as_computed() {
    let dir = tempdir();
    let long = format!("{}/{}.txt", "d".repeat(80), "n".repeat(60));
    write(&dir.path().join("src/dist"), "a.txt", b"alpha");
    write(&dir.path().join("src/dist"), "sub/b.bin", &[7; 1000]);
    write(&dir.path().join("src/dist"), &long, b"long name");
    let root = dir.path().join("src");
    let scanned = scan(
        &Source::Manifest(root.clone(), manifest(&[("dist", "dist")])),
        None,
    )
    .unwrap();
    let artifact = ToPublish {
        authorization: "Grant token.sig".into(),
        name: "dist".into(),
        path: "dist".into(),
        cid: scanned[0].cid.clone().unwrap(),
        kind: Kind::Collection,
        bytes: scanned[0].bytes,
    };
    let opened = Arc::new(anchored::open_root(&root).unwrap());
    let entry = anchored::open(&opened.fd, "dist").unwrap();
    let members = walk(&entry, MAX_FILES).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let bytes = runtime.block_on(async {
        let progress = Arc::new(Progress::default());
        let stream = body(opened, artifact, members.clone(), &progress);
        let mut stream = std::pin::pin!(stream);
        let mut bytes = Vec::new();
        while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert!(progress.done.load(Ordering::Relaxed));
        bytes
    });
    assert_eq!(bytes.len() as u64, tar_length(&members));
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::write(dir.path().join("dist.tar"), &bytes).unwrap();
    let status = std::process::Command::new("tar")
        .arg("-xf")
        .arg(dir.path().join("dist.tar"))
        .arg("-C")
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(out.join("sub/b.bin")).unwrap(), vec![7; 1000]);
    assert_eq!(fs::read(out.join(&long)).unwrap(), b"long name");
    // Sizes above ustar's octal field use GNU's base-256.
    let header = ustar_header(b"big", 20 << 30, b'0');
    assert_eq!(header[124], 0x80);
    assert_eq!(&header[128..136], &(20_u64 << 30).to_be_bytes());
}

#[test]
fn pax_records_count_their_own_length() {
    for name in ["a".repeat(101), "b".repeat(984), "c".repeat(990)] {
        let record = pax_path(&name);
        let text = String::from_utf8(record.clone()).unwrap();
        let (length, rest) = text.split_once(' ').unwrap();
        assert_eq!(length.parse::<usize>().unwrap(), record.len());
        assert_eq!(rest, format!("path={name}\n"));
    }
}

/// A fake artifact node: pings answer 204 after `delay`, uploads `status`
/// with the node's answer, and each upload's body is kept. Its first
/// `busy` uploads are answered 503 busy, and `too_large`'s 413.
#[derive(Clone)]
struct FakeNode {
    name: &'static str,
    delay: Duration,
    status: u16,
    code: &'static str,
    received: Received,
    busy: Arc<AtomicUsize>,
    too_large: Option<String>,
}

/// The authorization [`source`] gives the artifact of `cid`.
fn authorization(cid: &str) -> String {
    format!("Grant {cid}.sig")
}

/// Each upload's CID and body.
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

async fn serve(node: FakeNode) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let node = node.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0_u8; 8192];
                let end = loop {
                    if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    let read = stream.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                };
                let head = String::from_utf8_lossy(&request[..end]).to_string();
                let line = head.lines().next().unwrap_or_default().to_owned();
                let length: usize = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                let mut body = request[end..].to_vec();
                while body.len() < length {
                    let read = stream.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..read]);
                }
                let answer = if line.starts_with("GET /v1/ping ") {
                    tokio::time::sleep(node.delay).await;
                    "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_owned()
                } else if let Some(cid) = line
                    .strip_prefix("PUT /v1/uploads/")
                    .and_then(|rest| rest.split(' ').next())
                {
                    // Each upload carries its own artifact's authorization.
                    let sent = head.lines().find_map(|line| {
                        let (name, value) = line.split_once(": ")?;
                        name.eq_ignore_ascii_case("authorization").then_some(value)
                    });
                    assert_eq!(sent, Some(authorization(cid).as_str()));
                    node.received.lock().unwrap().push((cid.to_owned(), body));
                    let (status, code) = if node.too_large.as_deref() == Some(cid) {
                        (413, "too_large")
                    } else if node
                        .busy
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                            left.checked_sub(1)
                        })
                        .is_ok()
                    {
                        (503, "busy")
                    } else {
                        (node.status, node.code)
                    };
                    let json = if status == 201 {
                        format!(
                            r#"{{"cid":"{cid}","node":"{}","https":"https://{}.example/v1/blobs/{cid}","radiroh":null}}"#,
                            node.name, node.name
                        )
                    } else {
                        format!(r#"{{"code":"{code}"}}"#)
                    };
                    format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{json}",
                        json.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    origin
}

fn fake(name: &'static str, delay_ms: u64, status: u16, code: &'static str) -> FakeNode {
    FakeNode {
        name,
        delay: Duration::from_millis(delay_ms),
        status,
        code,
        received: Arc::default(),
        busy: Arc::default(),
        too_large: None,
    }
}

/// A run's source with a blob and a collection, and its grant file.
fn source(dir: &Path) -> GrantFile {
    let root = dir.join("src");
    write(&root, "target/tool", &[5; 3000]);
    write(&root, "dist/index.html", b"<p>hi</p>");
    write(&root, "dist/assets/app.js", b"run()");
    let scanned = scan(
        &Source::Manifest(
            root.clone(),
            manifest(&[("tool", "target/tool"), ("site", "dist")]),
        ),
        None,
    )
    .unwrap();
    GrantFile {
        root,
        artifacts: scanned
            .into_iter()
            .map(|scanned| ToPublish {
                name: scanned.name,
                path: scanned.path,
                authorization: authorization(scanned.cid.as_deref().unwrap()),
                cid: scanned.cid.unwrap(),
                kind: scanned.kind,
                bytes: scanned.bytes,
            })
            .collect(),
        deadline: None,
    }
}

#[tokio::test]
async fn publish_takes_the_nearest_node_and_passes_over_a_full_or_silent_one() {
    let dir = tempdir();
    let grant = source(dir.path());
    let near_full = fake("near", 0, 507, "insufficient_storage");
    let far = fake("far", 150, 201, "");
    let farther = fake("farther", 300, 201, "");
    // A node that does not answer at all.
    let silent = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        origin
    };
    let origins = vec![
        serve(farther.clone()).await,
        silent,
        serve(far.clone()).await,
        serve(near_full.clone()).await,
    ];
    let published = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap();
    assert_eq!(published.len(), 2);
    assert!(published.iter().all(|published| published.node == "far"));
    assert_eq!(published[0].cid, grant.artifacts[0].cid);
    // The full node was tried for each artifact: a smaller one may fit.
    assert_eq!(near_full.received.lock().unwrap().len(), 2);
    assert!(farther.received.lock().unwrap().is_empty());
    let received = far.received.lock().unwrap();
    assert_eq!(received[0], (grant.artifacts[0].cid.clone(), vec![5; 3000]));
    // The collection came as a tar of its members.
    let tar = &received[1].1;
    fs::write(dir.path().join("site.tar"), tar).unwrap();
    let out = dir.path().join("site");
    fs::create_dir(&out).unwrap();
    assert!(
        std::process::Command::new("tar")
            .arg("-xf")
            .arg(dir.path().join("site.tar"))
            .arg("-C")
            .arg(&out)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read(out.join("assets/app.js")).unwrap(), b"run()");
    assert_eq!(
        serde_json::to_value(&published[0]).unwrap()["https"],
        format!("https://far.example/v1/blobs/{}", grant.artifacts[0].cid)
    );
}

#[tokio::test]
async fn publish_waits_for_busy_nodes_and_takes_the_nearest_once_free() {
    let dir = tempdir();
    let grant = source(dir.path());
    let near = fake("near", 0, 201, "");
    let far = fake("far", 150, 201, "");
    // Every slot of both nodes taken at first.
    near.busy.store(1, Ordering::Relaxed);
    far.busy.store(1, Ordering::Relaxed);
    let origins = vec![serve(far.clone()).await, serve(near.clone()).await];
    let published = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap();
    assert!(published.iter().all(|published| published.node == "near"));
    assert_eq!(near.received.lock().unwrap().len(), 3);
    assert_eq!(far.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_node_that_refuses_one_artifact_still_takes_the_next() {
    let dir = tempdir();
    let grant = source(dir.path());
    let mut near = fake("near", 0, 201, "");
    near.too_large = Some(grant.artifacts[0].cid.clone());
    let far = fake("far", 150, 201, "");
    let origins = vec![serve(far.clone()).await, serve(near.clone()).await];
    let published = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap();
    assert_eq!(
        published
            .iter()
            .map(|published| published.node.as_str())
            .collect::<Vec<_>>(),
        ["far", "near"]
    );
    assert_eq!(far.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn busy_nodes_are_waited_for_until_the_deadline_only() {
    let dir = tempdir();
    let mut grant = source(dir.path());
    grant.deadline = Some(chrono::Utc::now().timestamp());
    let busy = fake("busy", 0, 503, "busy");
    let origins = vec![serve(busy.clone()).await];
    let error = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "no artifact node took tool (busy)");
    assert_eq!(busy.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn publish_fails_when_no_node_takes_an_artifact_or_it_changed() {
    let dir = tempdir();
    let grant = source(dir.path());
    let full = fake("full", 0, 507, "insufficient_storage");
    let origins = vec![serve(full).await];
    let error = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "no artifact node took tool (insufficient storage)"
    );
    let mismatch = fake("strict", 0, 422, "cid_mismatch");
    let origins = vec![
        serve(mismatch).await,
        serve(fake("other", 50, 201, "")).await,
    ];
    let error = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "tool changed after it was scanned (cid mismatch)"
    );
    // A file changed since the scan is not sent at all.
    write(&dir.path().join("src"), "target/tool", &[5; 10]);
    let origins = vec![serve(fake("any", 0, 201, "")).await];
    let error = publish(&client(false).unwrap(), &grant, &origins, true)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "tool changed after it was scanned");
    // Plain HTTP is refused outside tests.
    let error = publish(&client(false).unwrap(), &grant, &origins, false)
        .await
        .unwrap_err();
    assert!(error.to_string().starts_with("invalid node origin"));
}

#[tokio::test]
async fn a_grant_file_with_a_bad_authorization_uploads_nothing() {
    let dir = tempdir();
    let grant = source(dir.path());
    let node = fake("node", 0, 201, "");
    let origins = vec![serve(node.clone()).await];
    let longest = format!("Grant {}", "a".repeat(4096 - "Grant ".len()));
    for bad in [
        format!("{longest}a"),
        "Grant a\rb".into(),
        "Grant a\nb".into(),
        "Bearer token".into(),
        String::new(),
    ] {
        // The last one's, so that the first could have been uploaded.
        let mut grant = grant.clone();
        grant.artifacts.last_mut().unwrap().authorization = bad.clone();
        let error = publish(&client(false).unwrap(), &grant, &origins, true)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid grant file", "{bad:?}");
    }
    assert!(node.received.lock().unwrap().is_empty());
    // A file with one authorization for all is not read.
    let mut old = serde_json::to_value(&grant).unwrap();
    old["authorization"] = "Grant token.sig".into();
    for artifact in old["artifacts"].as_array_mut().unwrap() {
        artifact.as_object_mut().unwrap().remove("authorization");
    }
    assert!(serde_json::from_value::<GrantFile>(old).is_err());
}

#[derive(clap::Parser)]
struct Probe {
    #[command(subcommand)]
    command: BuilderCommand,
}

#[test]
fn the_commands_parse_as_the_app_calls_them() {
    let parsed = Probe::try_parse_from([
        "builder",
        "artifacts",
        "scan",
        "--root",
        "/home/ci/runs/r/src",
        "--manifest",
        "/var/lib/ghostrack-ci/artifacts/r/manifest.json",
        "--max-total-bytes",
        "10737418240",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        BuilderCommand::Artifacts {
            command: ArtifactsCommand::Scan {
                root: Some(_),
                manifest: Some(_),
                directory: None,
                max_total_bytes: Some(10_737_418_240),
            }
        }
    ));
    let parsed = Probe::try_parse_from([
        "builder",
        "artifacts",
        "scan",
        "--directory",
        "/home/ci/runs/r/artifacts",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        BuilderCommand::Artifacts {
            command: ArtifactsCommand::Scan {
                directory: Some(_),
                root: None,
                ..
            }
        }
    ));
    for refused in [
        &["builder", "artifacts", "scan"][..],
        &["builder", "artifacts", "scan", "--root", "/r"],
        &["builder", "artifacts", "scan", "--manifest", "/m"],
        &[
            "builder",
            "artifacts",
            "scan",
            "--directory",
            "/d",
            "--root",
            "/r",
            "--manifest",
            "/m",
        ],
        &["builder", "artifacts", "publish", "--grant-file", "/g"],
    ] {
        assert!(Probe::try_parse_from(refused).is_err(), "{refused:?}");
    }
    let parsed = Probe::try_parse_from([
        "builder",
        "artifacts",
        "publish",
        "--grant-file",
        "/var/lib/ghostrack-ci/artifacts/r/grant.json",
        "--nodes",
        "/var/lib/ghostrack-ci/artifacts/r/nodes.json",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        BuilderCommand::Artifacts {
            command: ArtifactsCommand::Publish { .. }
        }
    ));
    assert!(
        crate::Cli::try_parse_from([
            "ghost",
            "--compact",
            "radicle-ci",
            "builder",
            "artifacts",
            "scan",
            "--directory",
            "/d"
        ])
        .is_ok()
    );
    // The stage as the app runs it in a container, and on a Native VM.
    let parsed = crate::Cli::try_parse_from([
        "/src/.ghostrack-ci-stage-r/ghost",
        "--compact",
        "radicle-ci",
        "builder",
        "artifacts",
        "stage",
        "--root",
        "/src",
        "--path",
        "result/bin/tool",
        "--path",
        "-dist",
        "--to",
        "/src/.ghostrack-ci-stage-r/out",
        "--max-total-bytes",
        "10737418240",
        "--deadline",
        "1798761600",
    ])
    .unwrap();
    let crate::Command::RadicleCi {
        command:
            crate::RadicleCiCommand::Builder {
                command:
                    BuilderCommand::Artifacts {
                        command:
                            ArtifactsCommand::Stage {
                                root,
                                path,
                                directory,
                                to,
                                max_total_bytes,
                                deadline,
                            },
                    },
            },
    } = parsed.command
    else {
        panic!("not a stage");
    };
    assert_eq!(root.as_deref(), Some(Path::new("/src")));
    assert_eq!(path, ["result/bin/tool", "-dist"]);
    assert_eq!(directory, None);
    assert_eq!(to, Path::new("/src/.ghostrack-ci-stage-r/out"));
    assert_eq!((max_total_bytes, deadline), (10_737_418_240, 1_798_761_600));
    let parsed = Probe::try_parse_from([
        "builder",
        "artifacts",
        "stage",
        "--directory",
        "/home/ci/runs/r/artifacts",
        "--to",
        "/home/ci/runs/r/staged",
        "--max-total-bytes",
        "1",
        "--deadline",
        "2",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        BuilderCommand::Artifacts {
            command: ArtifactsCommand::Stage {
                directory: Some(_),
                root: None,
                ..
            }
        }
    ));
    let tail = ["--to", "/t", "--max-total-bytes", "1", "--deadline", "2"];
    for refused in [
        &["builder", "artifacts", "stage", "--root", "/r"][..],
        &["builder", "artifacts", "stage", "--path", "p"],
        &[
            "builder",
            "artifacts",
            "stage",
            "--directory",
            "/d",
            "--path",
            "p",
        ],
        &["builder", "artifacts", "stage"],
    ] {
        let argv: Vec<&str> = refused.iter().chain(&tail).copied().collect();
        assert!(Probe::try_parse_from(&argv).is_err(), "{argv:?}");
    }
    assert!(
        Probe::try_parse_from(["builder", "artifacts", "stage", "--directory", "/d"]).is_err(),
        "the destination, the cap and the deadline are required"
    );
}

#[test]
fn names_and_paths_are_plain() {
    for good in ["a", "dist/x", ".hidden", "a b"] {
        assert!(plain_relative(good), "{good}");
    }
    for bad in ["", "/a", "a/", "a//b", "./a", "a/../b", ".."] {
        assert!(!plain_relative(bad), "{bad:?}");
    }
    assert!(valid_name("tool-x86_64-linux"));
    assert!(!valid_name(""));
    assert!(!valid_name("a\nb"));
    assert!(!valid_name(&"x".repeat(256)));
}

// --- stage (item 505) -------------------------------------------------------

/// A deadline an hour away.
fn later() -> i64 {
    chrono::Utc::now().timestamp() + 3600
}

fn stage_paths(root: &Path, paths: &[&str], to: &Path, max: u64) -> anyhow::Result<u64> {
    stage::stage(
        &stage::Source::Paths(
            root.to_owned(),
            paths.iter().map(|path| (*path).to_owned()).collect(),
        ),
        to,
        max,
        later(),
    )
}

fn inode(path: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&fs::symlink_metadata(path).unwrap())
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "stages on Linux builders only")]
fn stage_follows_links_at_the_top_and_inside_and_hard_links_on_the_same_device() {
    use std::os::unix::fs::symlink;

    let dir = tempdir();
    let build = dir.path().join("build");
    write(&build, "store/bin/tool", b"tool bytes");
    write(&build, "store/share/doc.txt", b"doc");
    write(&build, "outside.txt", b"outside");
    symlink("../../outside.txt", build.join("store/share/link.txt")).unwrap();
    symlink("store", build.join("result")).unwrap();
    symlink("store/bin/tool", build.join("tool")).unwrap();
    let to = dir.path().join("out");
    let staged = stage_paths(&build, &["tool", "result", "result/bin/tool"], &to, 1 << 20).unwrap();
    assert_eq!(staged, 3);
    assert_eq!(fs::read(to.join("0")).unwrap(), b"tool bytes");
    assert!(fs::symlink_metadata(to.join("0")).unwrap().is_file());
    // On the same device the staged file is the build's own inode.
    assert_eq!(inode(&to.join("0")), inode(&build.join("store/bin/tool")));
    assert_eq!(fs::read(to.join("1/bin/tool")).unwrap(), b"tool bytes");
    assert_eq!(fs::read(to.join("1/share/link.txt")).unwrap(), b"outside");
    assert!(fs::symlink_metadata(to.join("1")).unwrap().is_dir());
    assert!(
        fs::symlink_metadata(to.join("1/share/link.txt"))
            .unwrap()
            .is_file()
    );
    assert_eq!(fs::read(to.join("2")).unwrap(), b"tool bytes");
    // Root's scan reads the staged copy as any other: no symlink left.
    let scanned = scan(
        &Source::Manifest(to.clone(), manifest(&[("tool", "0"), ("result", "1")])),
        None,
    )
    .unwrap();
    assert_eq!(scanned[0].kind, Kind::Blob);
    assert_eq!((scanned[1].kind, scanned[1].files), (Kind::Collection, 3));
}

#[test]
fn stage_skips_dangling_links_and_other_kinds_inside_and_refuses_them_at_the_top() {
    use std::os::unix::fs::symlink;

    let dir = tempdir();
    let build = dir.path().join("build");
    write(&build, "dist/a", b"a");
    symlink("missing", build.join("dist/dangling")).unwrap();
    // Dangling too: its target runs through a regular file.
    symlink("a/x", build.join("dist/through-a-file")).unwrap();
    // By command: rustix makes no FIFO on macOS.
    let made = std::process::Command::new("mkfifo")
        .arg(build.join("dist/fifo"))
        .status()
        .unwrap();
    assert!(made.success());
    symlink("fifo", build.join("dist/fifo-link")).unwrap();
    symlink("/dev/null", build.join("dist/device")).unwrap();
    symlink("dist/fifo", build.join("fifo")).unwrap();
    symlink("/dev/null", build.join("device")).unwrap();
    symlink("missing", build.join("dangling")).unwrap();
    let to = dir.path().join("out");
    assert_eq!(stage_paths(&build, &["dist"], &to, 1 << 20).unwrap(), 1);
    let names: Vec<String> = fs::read_dir(to.join("0"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["a"]);
    for (path, error) in [
        ("dangling", "dangling does not exist"),
        ("missing/x", "missing/x does not exist"),
        ("dist/a/x", "dist/a/x does not exist"),
        // Neither blocks: a FIFO or device is never opened for reading.
        ("fifo", "fifo is not a file or directory"),
        ("device", "device is not a file or directory"),
    ] {
        let to = dir.path().join(format!("out-{}", path.replace('/', "-")));
        let refused = stage_paths(&build, &[path], &to, 1 << 20).unwrap_err();
        assert_eq!(refused.to_string(), error);
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "stages on Linux builders only")]
fn stage_stops_at_a_cycle_a_fan_out_and_the_byte_cap() {
    use std::os::unix::fs::symlink;

    let dir = tempdir();
    let build = dir.path().join("build");
    write(&build, "loop/a", b"a");
    symlink("..", build.join("loop/up")).unwrap();
    let refused = stage_paths(&build, &["loop"], &dir.path().join("o1"), 1 << 20).unwrap_err();
    assert_eq!(refused.to_string(), "loop/up/loop is a directory cycle");
    // 23 links to 23 links to one directory of 512 dangling links, which
    // stage nothing: 270,848 entries below the last links alone.
    for (from, to, count) in [("a", "../b", 23), ("b", "../c", 23), ("c", "missing", 512)] {
        fs::create_dir_all(build.join(from)).unwrap();
        for n in 0..count {
            symlink(to, build.join(format!("{from}/{n}"))).unwrap();
        }
    }
    let refused = stage_paths(&build, &["a"], &dir.path().join("o2"), 1 << 20).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the artifacts have more than 262144 entries in all"
    );
    // A link to `/` stops at the bytes.
    symlink("/", build.join("everything")).unwrap();
    let refused = stage_paths(&build, &["everything"], &dir.path().join("o3"), 1).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the artifacts are larger than 1\u{a0}MiB in all"
    );
    // A directory of too many files.
    for n in 0..=MAX_FILES {
        write(&build, &format!("many/{n}"), b"");
    }
    let refused = stage_paths(&build, &["many"], &dir.path().join("o4"), 1 << 20).unwrap_err();
    assert_eq!(refused.to_string(), "many has more than 256 files");
}

/// What the documented limits allow is staged: several directories of
/// nearly 256 files each, and one of many directories.
#[test]
fn stage_takes_what_the_limits_of_a_run_allow() {
    let dir = tempdir();
    let build = dir.path().join("build");
    let paths = ["d0", "d1", "d2", "d3", "d4"];
    for path in paths {
        for n in 0..250 {
            write(&build, &format!("{path}/{n}"), path.as_bytes());
        }
    }
    let to = dir.path().join("out");
    assert_eq!(stage_paths(&build, &paths, &to, 1 << 20).unwrap(), 5);
    for index in 0..paths.len() {
        let staged = fs::read_dir(to.join(index.to_string())).unwrap().count();
        assert_eq!(staged, 250, "{index}");
    }
    write(&build, "tree/file", b"file");
    for n in 0..1100 {
        fs::create_dir(build.join(format!("tree/{n}"))).unwrap();
    }
    let to = dir.path().join("tree");
    assert_eq!(stage_paths(&build, &["tree"], &to, 1 << 20).unwrap(), 1);
    assert_eq!(fs::read(to.join("0/file")).unwrap(), b"file");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "stages on Linux builders only")]
fn stage_counts_the_bytes_it_reads_not_the_size_a_file_reports() {
    use std::os::unix::fs::symlink;

    let dir = tempdir();
    let build = dir.path().join("build");
    fs::create_dir_all(&build).unwrap();
    // `/proc` reports 0 bytes and is another device: copied as read.
    symlink("/proc/self/status", build.join("status")).unwrap();
    assert_eq!(
        fs::metadata(build.join("status")).unwrap().len(),
        0,
        "proc files report no size"
    );
    let to = dir.path().join("out");
    assert_eq!(stage_paths(&build, &["status"], &to, 1 << 20).unwrap(), 1);
    assert!(fs::read(to.join("0")).unwrap().starts_with(b"Name:"));
    assert_ne!(inode(&to.join("0")), inode(Path::new("/proc/self/status")));
    let refused = stage_paths(&build, &["status"], &dir.path().join("o2"), 10).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the artifacts are larger than 1\u{a0}MiB in all"
    );
}

#[test]
fn a_failed_hard_link_is_a_copy_on_another_device_or_another_users_file() {
    use rustix::io::Errno;

    for copied in [Errno::XDEV, Errno::PERM, Errno::NOENT] {
        assert!(stage::copy_instead(copied), "{copied:?}");
    }
    for refused in [Errno::NOSPC, Errno::IO, Errno::ROFS] {
        assert!(!stage::copy_instead(refused), "{refused:?}");
    }
}

#[test]
fn stage_refuses_an_existing_destination_and_stops_at_its_deadline() {
    let dir = tempdir();
    let build = dir.path().join("build");
    write(&build, "a", b"a");
    let to = dir.path().join("out");
    fs::create_dir(&to).unwrap();
    let refused = stage_paths(&build, &["a"], &to, 1 << 20).unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!("{} already exists", to.display())
    );
    let refused = stage::stage(
        &stage::Source::Paths(build.clone(), vec!["a".into()]),
        &dir.path().join("late"),
        1 << 20,
        chrono::Utc::now().timestamp() - 1,
    )
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the artifacts were not staged by the time limit"
    );
    let refused = stage_paths(&build, &["../a"], &dir.path().join("o"), 1 << 20).unwrap_err();
    assert_eq!(refused.to_string(), "invalid path \"../a\"");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "stages on Linux builders only")]
fn a_native_directory_is_staged_by_its_names_and_a_missing_one_stages_nothing() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;

    let dir = tempdir();
    let build = dir.path().join("build");
    write(&build, "store/tool", b"tool");
    write(&build, "artifacts/notes.txt", b"notes");
    symlink("../store/tool", build.join("artifacts/tool")).unwrap();
    let to = dir.path().join("staged");
    let staged = stage::stage(
        &stage::Source::Directory(build.join("artifacts")),
        &to,
        1 << 20,
        later(),
    )
    .unwrap();
    assert_eq!(staged, 2);
    assert_eq!(fs::read(to.join("tool")).unwrap(), b"tool");
    assert_eq!(fs::read(to.join("notes.txt")).unwrap(), b"notes");
    // The directory may be a link too.
    symlink("artifacts", build.join("linked")).unwrap();
    let staged = stage::stage(
        &stage::Source::Directory(build.join("linked")),
        &dir.path().join("again"),
        1 << 20,
        later(),
    )
    .unwrap();
    assert_eq!(staged, 2);
    // Missing: nothing, and no destination made.
    let gone = dir.path().join("gone-staged");
    let staged = stage::stage(
        &stage::Source::Directory(build.join("gone")),
        &gone,
        1 << 20,
        later(),
    )
    .unwrap();
    assert_eq!(staged, 0);
    assert!(!gone.exists());
    // Names are checked before anything is copied.
    write(&build, "bad/a\nb", b"x");
    let refused = stage::stage(
        &stage::Source::Directory(build.join("bad")),
        &dir.path().join("bad-staged"),
        1 << 20,
        later(),
    )
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "\"a\\nb\" is not a valid artifact name"
    );
    assert!(!dir.path().join("bad-staged").exists());
    let odd = std::ffi::OsStr::from_bytes(b"\xff");
    fs::create_dir_all(build.join("odd")).unwrap();
    fs::write(build.join("odd").join(odd), b"x").unwrap();
    let refused = stage::stage(
        &stage::Source::Directory(build.join("odd")),
        &dir.path().join("odd-staged"),
        1 << 20,
        later(),
    )
    .unwrap_err();
    assert_eq!(refused.to_string(), "the name \u{fffd} is not UTF-8");
    for n in 0..=MAX_ARTIFACTS {
        write(&build, &format!("lots/{n}"), b"");
    }
    let refused = stage::stage(
        &stage::Source::Directory(build.join("lots")),
        &dir.path().join("lots-staged"),
        1 << 20,
        later(),
    )
    .unwrap_err();
    assert_eq!(refused.to_string(), "more than 256 artifacts");
}
