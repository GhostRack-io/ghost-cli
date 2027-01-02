//! Build-key diagnostics at the process boundary.

use std::{ffi::OsStr, io::ErrorKind, net::TcpListener, process::Command};

fn check_invalid_key(key: &OsStr, diagnostic: &str) {
    let config = tempfile::tempdir().unwrap();
    let seed = config.path().join("selected.seed");
    let generated = Command::new(env!("CARGO_BIN_EXE_ghost"))
        .arg("--seed-file")
        .arg(&seed)
        .args(["key", "generate"])
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ghost"));
        command
            .args(["--api-url", &api_url, "builder", "list", "--seed-file"])
            .arg(&seed)
            .env("GHOST_BUILD_KEY", key);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stdout.contains("fixture_secret"), "{stdout}");
        assert!(!stderr.contains("fixture_secret"), "{stderr}");
        if json {
            let failure: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(failure["error"]["message"], diagnostic);
        } else {
            assert!(stderr.contains(diagnostic), "{stderr}");
        }
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[test]
fn build_key_with_header_control_characters_is_not_disclosed() {
    check_invalid_key(
        OsStr::new("ghb_fixture_secret\r\n"),
        "GHOST_BUILD_KEY must contain an app key beginning with ghb_, ghd_ or gha_",
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_build_key_is_not_disclosed() {
    use std::os::unix::ffi::OsStrExt as _;

    check_invalid_key(
        OsStr::from_bytes(b"ghb_fixture_secret\xff"),
        "GHOST_BUILD_KEY must be valid UTF-8",
    );
}

#[test]
fn empty_build_key_does_not_fall_back_to_a_seed() {
    check_invalid_key(
        OsStr::new(""),
        "GHOST_BUILD_KEY must contain an app key beginning with ghb_, ghd_ or gha_",
    );
}

#[cfg(unix)]
mod requests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt as _,
        path::Path,
        process::{Output, Stdio},
        time::{Duration, Instant},
    };

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signature, VerifyingKey};
    use ghostrack_client_api::account_auth::{
        AUTH_KEY_ID_HEADER, REQUEST_NONCE_HEADER, REQUEST_SIGNATURE_HEADER,
        REQUEST_TIMESTAMP_HEADER, RequestSignatureInput, canonical_request,
    };
    use reqwest::header::HeaderMap;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
        net::TcpListener,
        process::Command,
        time::timeout,
    };
    use uuid::Uuid;

    const LEASE_ID: &str = "01900000-0000-7000-8000-000000000123";

    fn ghost(config: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ghost"));
        command
            .env_remove("GHOST_BUILD_KEY")
            .env_remove("GHOST_SEED_FILE")
            .env("XDG_CONFIG_HOME", config)
            .env("XDG_DATA_HOME", config)
            .kill_on_drop(true);
        command
    }

    async fn generate(config: &Path, seed_file: Option<&Path>) -> anyhow::Result<Value> {
        let mut command = ghost(config);
        if let Some(path) = seed_file {
            command.arg("--seed-file").arg(path);
        }
        let output = command.args(["--json", "key", "generate"]).output().await?;
        assert!(output.status.success(), "{output:?}");
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    struct Received {
        method: String,
        target: String,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Received {
        fn verify(&self, key: &Value, method: &str, target: &str) -> anyhow::Result<Uuid> {
            assert_eq!(self.method, method);
            assert_eq!(self.target, target);
            assert!(!self.headers.contains_key("authorization"));
            let key_id = self.headers[AUTH_KEY_ID_HEADER].to_str()?;
            assert_eq!(key_id, key["authentication_key_id"].as_str().unwrap());
            let nonce = self.headers[REQUEST_NONCE_HEADER].to_str()?.parse()?;
            let timestamp_unix_ms = self.headers[REQUEST_TIMESTAMP_HEADER].to_str()?.parse()?;
            let signature = URL_SAFE_NO_PAD.decode(&self.headers[REQUEST_SIGNATURE_HEADER])?;
            let public =
                URL_SAFE_NO_PAD.decode(key["authentication_public_key"].as_str().unwrap())?;
            let verifying = VerifyingKey::from_bytes(public.as_slice().try_into()?)?;
            let idempotency_key = self
                .headers
                .get("idempotency-key")
                .map(|value| value.to_str())
                .transpose()?;
            verifying.verify_strict(
                &canonical_request(&RequestSignatureInput {
                    auth_key_id: key_id,
                    timestamp_unix_ms,
                    nonce,
                    method,
                    target,
                    body: &self.body,
                    idempotency_key,
                }),
                &Signature::from_slice(&signature)?,
            )?;
            Ok(nonce)
        }
    }

    async fn capture(command: Command, status: &str) -> anyhow::Result<Received> {
        let (request, output) = exchange(command, status, &json!({})).await?;
        assert_eq!(
            output.status.success(),
            status.starts_with('2'),
            "{output:?}"
        );
        Ok(request)
    }

    async fn exchange(
        mut command: Command,
        status: &str,
        reply: &Value,
    ) -> anyhow::Result<(Received, Output)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let output = command
            .env("GHOST_API_URL", url)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let request = async {
            let (stream, _) = listener.accept().await?;
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await?;
            let mut words = line.split_ascii_whitespace();
            let method = words.next().unwrap().to_owned();
            let target = words.next().unwrap().to_owned();
            let mut headers = HeaderMap::new();
            loop {
                line.clear();
                assert_ne!(
                    stream.read_line(&mut line).await?,
                    0,
                    "ended before headers"
                );
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                headers.insert(
                    reqwest::header::HeaderName::from_bytes(name.as_bytes())?,
                    value.trim().parse()?,
                );
            }
            let length = headers
                .get("content-length")
                .map_or(0, |value| value.to_str().unwrap().parse().unwrap());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await?;
            let reply = serde_json::to_vec(reply)?;
            stream.get_mut().write_all(
                format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", reply.len()).as_bytes()
            ).await?;
            stream.get_mut().write_all(&reply).await?;
            anyhow::Ok(Received {
                method,
                target,
                headers,
                body,
            })
        };
        let (request, output) = timeout(Duration::from_secs(15), async {
            tokio::try_join!(request, async { Ok(output.wait_with_output().await?) })
        })
        .await??;
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        Ok((request, output))
    }

    #[tokio::test]
    async fn the_saved_account_key_signs_exact_builder_requests() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let key = generate(config, None).await?;
        let mut list = ghost(config);
        list.args([
            "--json", "builder", "list", "--limit", "17", "--cursor", "page/1+",
        ]);
        let list = capture(list, "200 OK").await?;
        let nonce = list.verify(
            &key["keys"],
            "GET",
            "/v1/builders/leases?limit=17&cursor=page%2F1%2B",
        )?;
        assert!(list.body.is_empty());

        let provider = "01900000-0000-7000-8000-0000000000aa";
        let mut tiers = ghost(config);
        tiers
            .args(["--json", "builder", "tiers", "--provider", provider])
            .args(["--location", "eu-fra,DE"]);
        capture(tiers, "200 OK").await?.verify(
            &key["keys"],
            "GET",
            &format!("/v1/builders/tiers?providers={provider}&locations=eu-fra%2CDE"),
        )?;

        let selected_seed = config.join("selected.seed");
        let selected = generate(config, Some(&selected_seed)).await?;
        let ssh = config.join("ssh.pub");
        let ssh_public_key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
        std::fs::write(&ssh, ssh_public_key)?;
        let mut start = ghost(config);
        start
            .arg("--seed-file")
            .arg(&selected_seed)
            .args([
                "--json",
                "builder",
                "start",
                "--kind",
                "native",
                "--image",
                "debian-13",
                "--tier",
                "4k",
                "--duration",
                "600",
                "--idempotency-key",
                "fixture-idempotency-key",
                "--ssh-key-file",
            ])
            .arg(ssh);
        let start = capture(start, "202 Accepted").await?;
        assert_ne!(
            nonce,
            start.verify(
                &selected["keys"],
                "POST",
                "/api/mut/v1/builders/direct-leases"
            )?
        );
        assert_eq!(start.headers["idempotency-key"], "fixture-idempotency-key");
        assert_eq!(start.headers["content-type"], "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&start.body)?,
            json!({"kind":"native", "image":"debian-13", "tier":"4k", "duration_seconds":600,
                   "ssh_public_key":ssh_public_key, "sha256":null})
        );

        let mut delete = ghost(config);
        delete.args(["--json", "builder", "delete", LEASE_ID]);
        let delete = capture(delete, "200 OK").await?;
        delete.verify(
            &key["keys"],
            "DELETE",
            &format!("/api/mut/v1/builders/leases/{LEASE_ID}"),
        )?;
        assert!(delete.body.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn radicle_ci_runs_and_providers_send_what_they_name() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        generate(directory.path(), None).await?;
        let repo = "rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5";
        let provider = "01900000-0000-7000-8000-0000000000aa";

        let mut run = ghost(directory.path());
        run.args(["--json", "radicle-ci", "run", repo, "--max-time", "2h"])
            .args(["--provider", provider, "--location", "eu-fra,DE"]);
        let run = capture(run, "200 OK").await?;
        assert_eq!(run.target, "/api/mut/v1/apps/radicle_ci/runs");
        assert_eq!(
            serde_json::from_slice::<Value>(&run.body)?,
            json!({"rid": repo, "tier": "4k", "max_seconds": 7200,
                   "providers": [provider], "locations": ["eu-fra", "DE"]})
        );

        let mut plain = ghost(directory.path());
        plain.args(["--json", "radicle-ci", "run", repo]);
        let plain = capture(plain, "200 OK").await?;
        assert_eq!(
            serde_json::from_slice::<Value>(&plain.body)?,
            json!({"rid": repo, "tier": "4k"})
        );

        for (flags, method, body) in [
            (vec![], "GET", None),
            (
                vec!["--set", provider],
                "PUT",
                Some(json!({"trusted_providers": [provider]})),
            ),
            (
                vec!["--clear"],
                "PUT",
                Some(json!({"trusted_providers": []})),
            ),
        ] {
            let mut command = ghost(directory.path());
            command
                .args(["--json", "radicle-ci", "providers"])
                .args(flags);
            let received = capture(command, "200 OK").await?;
            assert_eq!(received.method, method);
            assert!(received.target.ends_with("/apps/radicle_ci/settings"));
            assert_eq!(serde_json::from_slice::<Value>(&received.body).ok(), body);
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_explicit_build_key_uses_the_legacy_bearer_protocol() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        generate(directory.path(), None).await?;
        let token = format!("ghb_{}", "f".repeat(43));
        let mut list = ghost(directory.path());
        list.args(["--json", "builder", "list"])
            .env("GHOST_BUILD_KEY", &token)
            .arg("--seed-file")
            .arg(directory.path().join("absent"));
        let received = capture(list, "200 OK").await?;
        assert_eq!(received.headers["authorization"], format!("Bearer {token}"));
        assert!(!received.headers.contains_key(AUTH_KEY_ID_HEADER));
        Ok(())
    }

    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";

    #[tokio::test]
    async fn builder_connect_and_ghostd_use_a_fresh_pinned_direct_endpoint() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        generate(config, None).await?;
        let seed = config.join("selected.seed");
        let identity = config.join("private-key");
        fs::write(&identity, "SSH stub only")?;
        let key = generate(config, Some(&seed)).await?;
        let ssh = config.join("ssh");
        fs::write(
            &ssh,
            r#"#!/bin/sh
set -eu
[ -z "${GHOST_BUILD_KEY+x}${GHOST_SEED_FILE+x}${GHOST_RECOVERY_SEED_FILE+x}" ]
printf '%s\n' "$@" > "$XDG_CONFIG_HOME/args"
printf '%s\n' "$GHOST_BUILDER_KNOWN_HOSTS_FILE" > "$XDG_CONFIG_HOME/pin-file"
cat -- "$GHOST_BUILDER_KNOWN_HOSTS_FILE" > "$XDG_CONFIG_HOME/pin"
exit 37
"#,
        )?;
        fs::set_permissions(ssh, fs::Permissions::from_mode(0o700))?;
        let target = format!("builder:{LEASE_ID}");
        let route = format!("/v1/builders/leases/{LEASE_ID}/ssh-endpoint");
        for args in [vec!["builder", "connect", LEASE_ID], vec!["x", &target]] {
            let shell = args[0] == "builder";
            let port = if shell { "46022" } else { "46023" };
            let mut cli = ghost(config);
            cli.env("PATH", format!("{}:/usr/bin:/bin", config.display()))
                .env("GHOST_SEED_FILE", &seed)
                .env("GHOST_RECOVERY_SEED_FILE", &seed)
                .args(args)
                .arg(if shell { "-i" } else { "--identity" })
                .arg(&identity)
                .args(["--", "true"]);
            let reply =
                json!({"host":"203.0.113.42", "port":port.parse::<u16>()?, "host_key":HOST_KEY});
            let (received, output) = exchange(cli, "200 OK", &reply).await?;
            received.verify(&key["keys"], "GET", &route)?;
            assert!(received.body.is_empty());
            assert!(!received.headers.contains_key("upgrade"));
            assert_eq!(
                output.status.code(),
                Some(if shell { 37 } else { 255 }),
                "{output:?}"
            );
            let argv = fs::read_to_string(config.join("args"))?;
            assert!(argv.contains("-F\nnone\n"));
            assert!(argv.contains("StrictHostKeyChecking=yes\n"));
            assert!(argv.contains("GlobalKnownHostsFile=none\n"));
            assert!(argv.contains("ForwardAgent=no\n"));
            assert!(argv.contains("ClearAllForwardings=yes\n"));
            assert!(argv.contains(&format!("-i\n{}\n", identity.display())));
            assert!(argv.contains(&format!("-p\n{port}\n-l\nroot\n--\n203.0.113.42\n")));
            assert_eq!(
                fs::read_to_string(config.join("pin"))?,
                format!("ghost-builder-{LEASE_ID} {HOST_KEY}\n")
            );
            let pin = fs::read_to_string(config.join("pin-file"))?;
            assert!(!Path::new(pin.trim_end()).exists());
        }

        let mut cli = ghost(config);
        cli.env("PATH", format!("{}:/usr/bin:/bin", config.display()))
            .env(
                "GHOST_BUILD_KEY",
                "gha_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
            )
            .args(["builder", "connect", LEASE_ID]);
        let reply = json!({"host":"203.0.113.42", "port":46022, "host_key":HOST_KEY});
        let (received, output) = exchange(cli, "200 OK", &reply).await?;
        assert_eq!(received.target, route);
        assert_eq!(
            received.headers["authorization"],
            "Bearer gha_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
        );
        assert_eq!(output.status.code(), Some(37), "{output:?}");
        Ok(())
    }

    #[tokio::test]
    async fn legacy_or_invalid_builder_endpoint_never_starts_ssh() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let ssh = config.join("ssh");
        fs::write(&ssh, "#!/bin/sh\nexit 37\n")?;
        fs::set_permissions(ssh, fs::Permissions::from_mode(0o700))?;
        for (status, reply, diagnostic) in [
            (
                "409 Conflict",
                json!({"code":"builder_ssh_legacy"}),
                "Use the previous ghost CLI until the lease ends",
            ),
            (
                "200 OK",
                json!({"host":"203.0.113.42","port":46022,"host_key":format!("{HOST_KEY}\n* {HOST_KEY}")}),
                "invalid SSH host key",
            ),
        ] {
            let mut cli = ghost(config);
            cli.env("PATH", format!("{}:/usr/bin:/bin", config.display()))
                .env(
                    "GHOST_BUILD_KEY",
                    "ghb_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
                )
                .args(["builder", "connect", LEASE_ID]);
            let (received, output) = exchange(cli, status, &reply).await?;
            assert_eq!(
                received.target,
                format!("/v1/builders/leases/{LEASE_ID}/ssh-endpoint")
            );
            assert_eq!(output.status.code(), Some(255), "{output:?}");
            assert!(String::from_utf8(output.stderr)?.contains(diagnostic));
        }
        Ok(())
    }

    /// What the fake backend does with one request.
    enum Answer {
        Reply(&'static str, Value),
        /// Reply after a while, so the test can signal ghost meanwhile.
        Slow(&'static str, Value),
        /// Close the connection without an answer.
        Drop,
    }

    #[derive(Clone)]
    struct Call {
        line: String,
        key: Option<String>,
        body: Value,
    }

    type Calls = std::sync::Arc<std::sync::Mutex<Vec<Call>>>;

    /// A backend that answers each request as `answer` says, given the request
    /// line and how often that line came before.
    async fn backend(
        answer: impl Fn(&str, usize) -> Answer + Send + 'static,
    ) -> anyhow::Result<(String, Calls)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let calls = Calls::default();
        let log = calls.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let line = line.trim_end().trim_end_matches(" HTTP/1.1").to_owned();
                let (mut length, mut key) = (0, None);
                let mut header = String::new();
                loop {
                    header.clear();
                    assert_ne!(stream.read_line(&mut header).await.unwrap(), 0);
                    let Some((name, value)) = header.trim_end().split_once(':') else {
                        break;
                    };
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().unwrap(),
                        "idempotency-key" => key = Some(value.trim().to_owned()),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                let before = {
                    let mut calls = log.lock().unwrap();
                    let before = calls.iter().filter(|call| call.line == line).count();
                    calls.push(Call {
                        line: line.clone(),
                        key,
                        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                    });
                    before
                };
                let (status, reply) = match answer(&line, before) {
                    Answer::Reply(status, reply) => (status, reply),
                    Answer::Slow(status, reply) => {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        (status, reply)
                    }
                    Answer::Drop => continue,
                };
                let reply = reply.to_string();
                let _ = stream
                    .get_mut()
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                            reply.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        Ok((url, calls))
    }

    const START: &str = "POST /api/mut/v1/builders/direct-leases";
    const PROVIDER: &str = "01900000-0000-7000-8000-0000000000aa";

    fn lease_line() -> String {
        format!("GET /v1/builders/leases/{LEASE_ID}")
    }

    fn lease(state: &str, provider: Option<&str>) -> Value {
        json!({"id": LEASE_ID, "state": state, "provider_id": provider,
               "amount_microusd": 1200})
    }

    /// A lease that is ready at once on `PROVIDER`.
    fn ready(line: &str) -> Answer {
        if line == START {
            Answer::Reply("202 Accepted", lease("queued", None))
        } else if line.ends_with("/ssh-endpoint") {
            Answer::Reply(
                "200 OK",
                json!({"host":"203.0.113.42", "port":46022, "host_key":HOST_KEY}),
            )
        } else {
            Answer::Reply("200 OK", lease("ready", Some(PROVIDER)))
        }
    }

    fn lines(calls: &Calls) -> Vec<String> {
        calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| call.line.clone())
            .collect()
    }

    fn deleted(calls: &Calls) -> bool {
        lines(calls).contains(&format!("DELETE /api/mut/v1/builders/leases/{LEASE_ID}"))
    }

    /// `ghost builder run` against `url`, with `script` as `ssh`.
    async fn run_command(
        config: &Path,
        url: &str,
        script: &str,
        extra: &[&str],
    ) -> anyhow::Result<Command> {
        generate(config, None).await?;
        let ssh = config.join("ssh");
        fs::write(&ssh, format!("#!/bin/sh\n{script}\n"))?;
        fs::set_permissions(ssh, fs::Permissions::from_mode(0o700))?;
        let public = config.join("ssh.pub");
        fs::write(&public, HOST_KEY)?;
        let mut command = ghost(config);
        command
            .env("PATH", format!("{}:/usr/bin:/bin", config.display()))
            .env("GHOST_API_URL", url)
            .args(["builder", "run", "--tier", "2k", "--kind", "native"])
            .args(["--image", "debian-13", "--ssh-key-file"])
            .arg(public)
            .args(extra)
            .args(["--", "uname", "-a"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command)
    }

    /// Stub `ssh` that records that it ran.
    const RAN: &str = r#"touch "$XDG_CONFIG_HOME/ran"; printf out; exit 7"#;

    async fn finish(child: tokio::process::Child) -> anyhow::Result<(Output, String)> {
        let output = timeout(Duration::from_mins(1), child.wait_with_output()).await??;
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Ok((output, stderr))
    }

    #[tokio::test]
    async fn run_passes_the_commands_input_output_and_code_and_deletes() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let (url, calls) = backend(|line, _| ready(line)).await?;
        let script = r#"printf '%s\n' "$@" > "$XDG_CONFIG_HOME/args"
cat > "$XDG_CONFIG_HOME/stdin"; printf out; exit 7"#;
        // More than a pipe holds, with NUL and bytes that are not UTF-8.
        let input: Vec<u8> = [0, 0xff, b'a', b'\n', 0xc3]
            .into_iter()
            .cycle()
            .take(1 << 20)
            .collect();
        let mut command = run_command(config, &url, script, &["--max-time", "15m"]).await?;
        command.stdin(Stdio::piped());
        let mut child = command.spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let sent = input.clone();
        let writer = tokio::spawn(async move { stdin.write_all(&sent).await });
        let (output, stderr) = finish(child).await?;
        writer.await??;
        assert_eq!(output.status.code(), Some(7), "{stderr}");
        assert_eq!(output.stdout, b"out");
        assert!(stderr.contains(&format!("lease {LEASE_ID}")), "{stderr}");
        assert!(
            stderr.contains(&format!("Deleted lease {LEASE_ID}, charged $0.0012")),
            "{stderr}"
        );
        assert_eq!(fs::read(config.join("stdin"))?, input);
        let argv = fs::read_to_string(config.join("args"))?;
        assert!(argv.contains("-T\n-o\nBatchMode=yes\n"), "{argv}");
        assert!(argv.ends_with("203.0.113.42\nuname\n-a\n"), "{argv}");
        assert_eq!(
            lines(&calls),
            [
                START.to_owned(),
                lease_line(),
                format!("{}/ssh-endpoint", lease_line()),
                format!("DELETE /api/mut/v1/builders/leases/{LEASE_ID}"),
            ]
        );
        let body = calls.lock().unwrap()[0].body.clone();
        assert_eq!(body["duration_seconds"], 900);
        assert!(body.get("providers").is_none() && body.get("locations").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn run_sends_its_filters_and_only_runs_on_a_named_provider() -> anyhow::Result<()> {
        let other = "01900000-0000-7000-8000-0000000000bb";
        for (provider, code) in [(Some(PROVIDER), 7), (Some(other), 255), (None, 255)] {
            let directory = tempfile::tempdir()?;
            let config = directory.path();
            let (url, calls) = backend(move |line, _| {
                if line == format!("GET /v1/builders/leases/{LEASE_ID}") {
                    Answer::Reply("200 OK", lease("ready", provider))
                } else {
                    ready(line)
                }
            })
            .await?;
            let filters = ["--provider", PROVIDER, "--location", "eu,de"];
            let child = run_command(config, &url, RAN, &filters).await?.spawn()?;
            let (output, stderr) = finish(child).await?;
            assert_eq!(output.status.code(), Some(code), "{stderr}");
            assert_eq!(config.join("ran").exists(), code == 7);
            assert!(deleted(&calls));
            let body = calls.lock().unwrap()[0].body.clone();
            assert_eq!(body["providers"], json!([PROVIDER]));
            assert_eq!(body["locations"], json!(["europe", "DE"]));
            assert_eq!(body["duration_seconds"], 7_200);
        }
        Ok(())
    }

    #[tokio::test]
    async fn run_deletes_a_lease_that_ended_before_it_was_ready() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let (url, calls) = backend(|line, _| {
            if line == format!("GET /v1/builders/leases/{LEASE_ID}") {
                Answer::Reply("200 OK", lease("finished", None))
            } else {
                ready(line)
            }
        })
        .await?;
        let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(255), "{stderr}");
        assert!(output.stdout.is_empty() && !config.join("ran").exists());
        assert!(deleted(&calls), "{stderr}");
        Ok(())
    }

    #[tokio::test]
    async fn run_is_refused_without_a_lease() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let (url, calls) = backend(|_, _| {
            Answer::Reply("400 Bad Request", json!({"code":"no_matching_offering"}))
        })
        .await?;
        let child = run_command(config, &url, RAN, &["--location", "na"])
            .await?
            .spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(255), "{stderr}");
        assert!(
            stderr.contains("no builder is available from these providers and locations now"),
            "{stderr}"
        );
        assert!(
            stderr.contains("for the continent, use north-america"),
            "{stderr}"
        );
        assert_eq!(lines(&calls), [START]);
        Ok(())
    }

    #[tokio::test]
    async fn a_trial_s_limit_says_what_lifts_it() -> anyhow::Result<()> {
        for (body, says) in [
            (
                json!({"code":"trial_limit"}),
                "too many builders at once for a trial; a deposit lifts the trial's limits (403 Forbidden)",
            ),
            (
                json!({"code":"forbidden"}),
                "builder API returned 403 Forbidden",
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let config = directory.path();
            let (url, calls) =
                backend(move |_, _| Answer::Reply("403 Forbidden", body.clone())).await?;
            let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
            let (output, stderr) = finish(child).await?;
            assert_eq!(output.status.code(), Some(255), "{stderr}");
            assert!(stderr.contains(says), "{stderr}");
            assert_eq!(lines(&calls), [START]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_conflict_says_what_it_is() -> anyhow::Result<()> {
        for (code, says) in [
            (
                "idempotency_key_reused",
                "the idempotency key was already used for a different request",
            ),
            (
                "renter_builder_lease_conflict",
                "too many builders are open on this account; stop one or wait for one to end",
            ),
            (
                "renter_builder_daily_limit",
                "this account has started its maximum number of builders for 24 hours",
            ),
            (
                "admission_lost",
                "this builder's reservation has ended; start another one",
            ),
            (
                "something_new",
                "the builder request conflicts with its current state",
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let config = directory.path();
            let (url, calls) =
                backend(move |_, _| Answer::Reply("409 Conflict", json!({ "code": code }))).await?;
            let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
            let (output, stderr) = finish(child).await?;
            assert_eq!(output.status.code(), Some(255), "{stderr}");
            assert!(
                stderr.contains(&format!("{says} (409 Conflict)")),
                "{stderr}"
            );
            assert_eq!(lines(&calls), [START]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn run_names_what_the_balance_lacks() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let (url, calls) = backend(|_, _| {
            Answer::Reply(
                "402 Payment Required",
                json!({"code": "insufficient_balance", "message": "not shown",
                       "reservation_microusd": 2_760_000, "missing_microusd": 500_000,
                       "protected_microusd": 5_000_000}),
            )
        })
        .await?;
        let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(255), "{stderr}");
        assert!(
            stderr.contains(
                "A 2k builder reserves $2.76. Add $0.50 to your balance, $5.00 of which is protected"
            ),
            "{stderr}"
        );
        assert!(!stderr.contains("not shown"), "{stderr}");
        assert_eq!(lines(&calls), [START]);
        Ok(())
    }

    #[tokio::test]
    async fn run_asks_again_when_the_starts_answer_is_lost() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let (url, calls) = backend(|line, before| {
            if line == START && before == 0 {
                Answer::Drop
            } else {
                ready(line)
            }
        })
        .await?;
        let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(7), "{stderr}");
        assert!(deleted(&calls), "{stderr}");
        let calls = calls.lock().unwrap();
        assert_eq!(calls[1].line, START);
        assert!(calls[0].key.is_some());
        assert_eq!(calls[0].key, calls[1].key);
        assert_eq!(calls[0].body, calls[1].body);
        Ok(())
    }

    #[tokio::test]
    async fn run_asks_again_for_an_ssh_endpoint_the_backend_did_not_answer() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let (url, calls) = backend(|line, before| {
            if line.ends_with("/ssh-endpoint") && before == 0 {
                Answer::Reply("503 Service Unavailable", json!({}))
            } else {
                ready(line)
            }
        })
        .await?;
        let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(7), "{stderr}");
        assert!(deleted(&calls), "{stderr}");
        let endpoint = format!("{}/ssh-endpoint", lease_line());
        assert_eq!(
            lines(&calls)
                .iter()
                .filter(|line| **line == endpoint)
                .count(),
            2
        );
        Ok(())
    }

    #[tokio::test]
    async fn run_waits_for_a_new_lease_a_replica_does_not_know_yet() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let unknown = || Answer::Reply("404 Not Found", json!({}));
        let (url, calls) = backend(move |line, before| {
            if line == lease_line() && before == 0 {
                unknown()
            } else {
                ready(line)
            }
        })
        .await?;
        let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(7), "{stderr}");
        assert!(deleted(&calls), "{stderr}");

        // An ID that `get` is asked about is not a new lease.
        let (url, calls) = backend(move |_, _| unknown()).await?;
        let child = ghost(config)
            .env("GHOST_API_URL", url)
            .args(["builder", "get", LEASE_ID, "--wait", "60"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (output, stderr) = finish(child).await?;
        assert!(!output.status.success(), "{stderr}");
        assert_eq!(lines(&calls), [lease_line()]);
        Ok(())
    }

    #[tokio::test]
    async fn run_keeps_deleting_while_the_backend_restarts() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        let first = std::sync::OnceLock::new();
        let (url, _) = backend(move |line, _| {
            if line.starts_with("DELETE ")
                && first.get_or_init(Instant::now).elapsed() < Duration::from_secs(8)
            {
                Answer::Reply("503 Service Unavailable", json!({}))
            } else {
                ready(line)
            }
        })
        .await?;
        let child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let (output, stderr) = finish(child).await?;
        assert_eq!(output.status.code(), Some(7), "{stderr}");
        assert!(stderr.contains("trying again in"), "{stderr}");
        assert!(
            stderr.contains(&format!("Deleted lease {LEASE_ID}")),
            "{stderr}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn run_ends_at_once_on_a_signal_while_no_start_has_connected() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let config = directory.path();
        // A port nothing listens on.
        let url = {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            format!("http://{}", listener.local_addr()?)
        };
        let mut child = run_command(config, &url, RAN, &[]).await?.spawn()?;
        let pid = child.id().unwrap().to_string();
        let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
        let line = timeout(Duration::from_secs(30), stderr.next_line())
            .await??
            .unwrap_or_default();
        assert!(line.contains("asking again in"), "{line}");
        let kill = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()?;
        assert!(kill.success());
        let status = timeout(Duration::from_secs(10), child.wait()).await??;
        assert_eq!(status.code(), Some(143));
        while let Some(line) = stderr.next_line().await? {
            assert!(!line.contains("may be running"), "{line}");
        }
        Ok(())
    }

    #[derive(Clone, Copy, PartialEq)]
    enum During {
        Start,
        Wait,
        Ssh,
    }

    #[tokio::test]
    async fn run_deletes_the_lease_on_a_signal() -> anyhow::Result<()> {
        for during in [During::Start, During::Wait, During::Ssh] {
            let directory = tempfile::tempdir()?;
            let config = directory.path();
            let (url, calls) = backend(move |line, _| {
                if line == START && during == During::Start {
                    Answer::Slow("202 Accepted", lease("queued", None))
                } else if line == format!("GET /v1/builders/leases/{LEASE_ID}")
                    && during == During::Wait
                {
                    Answer::Reply("200 OK", lease("provisioning", None))
                } else {
                    ready(line)
                }
            })
            .await?;
            let script = r#"touch "$XDG_CONFIG_HOME/ran"; exec sleep 30"#;
            let child = run_command(config, &url, script, &[]).await?.spawn()?;
            let pid = child.id().unwrap().to_string();
            timeout(Duration::from_secs(30), async {
                loop {
                    let reached = match during {
                        During::Start => !calls.lock().unwrap().is_empty(),
                        During::Wait => lines(&calls).contains(&lease_line()),
                        During::Ssh => config.join("ran").exists(),
                    };
                    if reached {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await?;
            let kill = std::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status()?;
            assert!(kill.success());
            let (output, stderr) = finish(child).await?;
            assert_eq!(output.status.code(), Some(143), "{stderr}");
            assert!(deleted(&calls), "{stderr}");
            assert_eq!(config.join("ran").exists(), during == During::Ssh);
        }
        Ok(())
    }
}
