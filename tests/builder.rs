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
        "GHOST_BUILD_KEY must contain a Build key beginning with ghb_",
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
        "GHOST_BUILD_KEY must contain a Build key beginning with ghb_",
    );
}

#[cfg(unix)]
mod requests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt as _,
        path::Path,
        process::{Output, Stdio},
        time::Duration,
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
                "ghb_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
            )
            .args(["builder", "connect", LEASE_ID]);
        let reply = json!({"host":"203.0.113.42", "port":46022, "host_key":HOST_KEY});
        let (received, output) = exchange(cli, "200 OK", &reply).await?;
        assert_eq!(received.target, route);
        assert_eq!(
            received.headers["authorization"],
            "Bearer ghb_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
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
}
