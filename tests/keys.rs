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

/// `culvert keygen -o <out>` under `umask`.
async fn keygen(out: &std::path::Path, umask: &str) -> std::process::Output {
    let script = format!(
        "umask {umask} && exec {} keygen -o {}",
        env!("CARGO_BIN_EXE_culvert"),
        out.display()
    );
    Command::new("sh")
        .args(["-c", &script])
        .output()
        .await
        .unwrap()
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Names in `dir` other than `keep`.
fn others(dir: &std::path::Path, keep: &[&str]) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !keep.contains(&name.as_str()))
        .collect()
}

/// Even under a umask that grants everyone everything, the private key is
/// owner-only; a second keygen replaces a pair, a world-readable key
/// included, with a matching owner-only one. The final mode shows only
/// that the key was created owner-only, not that it never had another mode:
/// `create_private` pins that.
#[tokio::test]
async fn keygen_writes_an_owner_only_key_and_replaces_a_pair() {
    let fx = Fixture::new("keygen");
    let out = fx.path("k");
    let key = fx.path("k.key");
    let public = fx.path("k.pub");
    assert!(keygen(&out, "000").await.status.success());
    assert_eq!(mode(&key), 0o600);

    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let first = std::fs::read(&key).unwrap();
    let again = keygen(&out, "000").await;
    assert!(again.status.success(), "{again:?}");
    assert_eq!(mode(&key), 0o600);
    let private = culvert::keys::load_secret(&key).unwrap();
    assert_ne!(std::fs::read(&key).unwrap(), first);
    assert_eq!(
        culvert::keys::load_public(&public).unwrap(),
        culvert::keys::public_of(&private)
    );
    assert_eq!(others(&fx.dir, &["k.key", "k.pub"]), Vec::<String>::new());
}

/// A `.pub` that cannot be replaced leaves the old pair as it was and
/// nothing beside it, and does not stand in the way once it is fixed.
#[tokio::test]
async fn a_keygen_that_fails_leaves_the_old_pair() {
    let fx = Fixture::new("keygen-fail");
    let out = fx.path("k");
    let key = fx.path("k.key");
    let public = fx.path("k.pub");
    std::fs::write(&key, b"old").unwrap();
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("in the way"), b"").unwrap();
    let failed = keygen(&out, "022").await;
    assert!(!failed.status.success());
    assert_eq!(std::fs::read(&key).unwrap(), b"old");
    assert_eq!(others(&fx.dir, &["k.key", "k.pub"]), Vec::<String>::new());

    std::fs::remove_dir_all(&public).unwrap();
    assert!(keygen(&out, "022").await.status.success());
    let private = culvert::keys::load_secret(&key).unwrap();
    assert_eq!(
        culvert::keys::load_public(&public).unwrap(),
        culvert::keys::public_of(&private)
    );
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
