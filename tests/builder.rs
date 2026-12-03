//! Build-key diagnostics at the process boundary.

use std::{ffi::OsStr, io::ErrorKind, net::TcpListener, process::Command};

fn check_invalid_key(key: &OsStr, diagnostic: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ghost"));
        command
            .args(["--api-url", &api_url, "builder", "list"])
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
        "set GHOST_BUILD_KEY to the Build key for this lease",
    );
}
