//! Key files: `culvert keygen` writes a private key no one else can read,
//! a key of the wrong length is refused at start, and a running side names
//! both public keys.

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

use base64::{engine::general_purpose::STANDARD, Engine};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::timeout;

mod stack;
use stack::*;

fn culvert() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_culvert"));
    cmd.env("NO_COLOR", "1").kill_on_drop(true);
    cmd
}

/// Even under a umask that grants everyone everything, the private key is
/// owner-only, and a second keygen to the same name does not touch it.
#[tokio::test]
async fn keygen_writes_an_owner_only_key_and_never_overwrites_one() {
    let fx = Fixture::new("keygen");
    let out = fx.path("k");
    let keygen = format!(
        "umask 000 && exec {} keygen -o {}",
        env!("CARGO_BIN_EXE_culvert"),
        out.display()
    );
    let status = Command::new("sh")
        .args(["-c", &keygen])
        .stdout(Stdio::null())
        .status()
        .await
        .unwrap();
    assert!(status.success());
    let key = fx.path("k.key");
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    let first = std::fs::read(&key).unwrap();

    let again = Command::new("sh")
        .args(["-c", &keygen])
        .output()
        .await
        .unwrap();
    assert!(!again.status.success());
    let err = String::from_utf8_lossy(&again.stderr);
    assert!(err.contains("exists"), "{err}");
    assert_eq!(std::fs::read(&key).unwrap(), first);
}

#[tokio::test]
async fn a_key_that_is_not_32_bytes_stops_serve_at_once() {
    let fx = Fixture::new("keylen");
    let our = fx.path("our.key");
    let peer = fx.path("peer.pub");
    std::fs::write(&our, STANDARD.encode(&fx.server.private)).unwrap();
    std::fs::write(&peer, STANDARD.encode(&fx.client.public[..16])).unwrap();
    let out = timeout(
        BOUND,
        culvert()
            .args(["serve", "--listen", "127.0.0.1:0", "--our-key"])
            .arg(&our)
            .arg("--peer-pub")
            .arg(&peer)
            .output(),
    )
    .await
    .expect("serve did not exit")
    .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("16 bytes") && err.contains("peer.pub"),
        "{err}"
    );
}

/// A running side logs its own public key, derived from its private key,
/// and the key it pins.
#[tokio::test]
async fn serve_names_both_public_keys_at_start() {
    let fx = Fixture::new("keylog");
    let our = fx.path("our.key");
    let peer = fx.path("peer.pub");
    std::fs::write(&our, STANDARD.encode(&fx.server.private)).unwrap();
    std::fs::write(&peer, STANDARD.encode(&fx.client.public)).unwrap();
    let mut serve = culvert()
        .args(["serve", "--listen", "127.0.0.1:0", "--our-key"])
        .arg(&our)
        .arg("--peer-pub")
        .arg(&peer)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(serve.stdout.take().unwrap()).lines();
    let line = timeout(BOUND, async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("our_pub=") {
                return line;
            }
        }
        panic!("serve exited without naming its keys");
    })
    .await
    .expect("no key line");
    assert!(
        line.contains(&format!("our_pub={}", STANDARD.encode(&fx.server.public))),
        "{line}"
    );
    assert!(
        line.contains(&format!("peer_pub={}", STANDARD.encode(&fx.client.public))),
        "{line}"
    );
    serve.kill().await.unwrap();
}
