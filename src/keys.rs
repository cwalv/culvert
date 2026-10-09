use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use snow::params::DHChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::{Builder, Keypair};

use crate::cli::KeygenArgs;
use crate::secure::NOISE_PARAMS;

/// Bytes in a Curve25519 key, private or public.
pub const KEY_LEN: usize = 32;

/// Generate a fresh Noise static keypair for the configured params.
pub fn generate() -> Result<Keypair> {
    let params = NOISE_PARAMS.parse().context("parse noise params")?;
    Builder::new(params)
        .generate_keypair()
        .context("generate keypair")
}

pub fn keygen(args: KeygenArgs) -> Result<()> {
    let kp = generate()?;
    let key_path = format!("{}.key", args.out);
    let pub_path = format!("{}.pub", args.out);

    let mut key = create_private(Path::new(&key_path))?;
    key.write_all(STANDARD.encode(&kp.private).as_bytes())
        .with_context(|| format!("write {key_path}"))?;
    fs::write(&pub_path, STANDARD.encode(&kp.public))
        .with_context(|| format!("write {pub_path}"))?;

    println!("wrote {key_path} (private, 0600) and {pub_path} (public)");
    println!("public key: {}", STANDARD.encode(&kp.public));
    Ok(())
}

/// A new file at `path` that only its owner can read or write from the
/// moment it exists; an existing file is never reused.
pub fn create_private(path: &Path) -> Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| match path.exists() {
            true => format!("{} exists; remove it to generate a new key", path.display()),
            false => format!("create {}", path.display()),
        })
}

/// Load a base64-encoded key (private or public) from a file.
pub fn load_key(path: &Path) -> Result<Vec<u8>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes = STANDARD
        .decode(text.trim())
        .with_context(|| format!("base64-decode {}", path.display()))?;
    if bytes.len() != KEY_LEN {
        bail!(
            "{} holds {} bytes, not a {KEY_LEN}-byte key",
            path.display(),
            bytes.len()
        );
    }
    Ok(bytes)
}

pub fn load_secret(path: &Path) -> Result<Vec<u8>> {
    load_key(path)
}

pub fn load_public(path: &Path) -> Result<Vec<u8>> {
    load_key(path)
}

/// The public key of `private`.
pub fn public_of(private: &[u8]) -> Vec<u8> {
    let mut dh = DefaultResolver
        .resolve_dh(&DHChoice::Curve25519)
        .expect("the default resolver has Curve25519");
    dh.set(private);
    dh.pubkey().to_vec()
}

/// A public key as its `.pub` file holds it.
pub fn encode(public: &[u8]) -> String {
    STANDARD.encode(public)
}

/// The startup line naming both keys, so a mismatch can be read off the logs
/// of both ends.
pub fn log_keys(side: &str, our_key: &[u8], peer_pub: &[u8]) {
    tracing::info!(
        our_pub = %encode(&public_of(our_key)),
        peer_pub = %encode(peer_pub),
        "culvert {side}: this side's public key and the pinned --peer-pub"
    );
}

/// Characters of a public key's base64 that name it in logs and events.
const FINGERPRINT_CHARS: usize = 16;

/// Names a public key: the start of its base64, as in its `.pub` file.
pub fn fingerprint(public: &[u8]) -> String {
    let mut text = STANDARD.encode(public);
    text.truncate(FINGERPRINT_CHARS);
    text
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("culvert-keys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The private key file is owner-only before a byte of the key is in it.
    #[test]
    fn a_private_file_is_owner_only_before_anything_is_written() {
        let dir = scratch("mode");
        let path = dir.join("k.key");
        let file = create_private(&path).unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        let again = create_private(&path).unwrap_err();
        assert!(format!("{again:#}").contains("exists"), "{again:#}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_of_another_length_is_refused() {
        let dir = scratch("len");
        let short = dir.join("short.pub");
        fs::write(&short, STANDARD.encode([7u8; 31])).unwrap();
        let err = format!("{:#}", load_public(&short).unwrap_err());
        assert!(
            err.contains("31 bytes") && err.contains("short.pub"),
            "{err}"
        );
        let good = dir.join("good.pub");
        fs::write(&good, STANDARD.encode([7u8; KEY_LEN])).unwrap();
        assert_eq!(load_public(&good).unwrap(), [7u8; KEY_LEN]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_public_key_derives_from_the_private_one() {
        let kp = generate().unwrap();
        assert_eq!(public_of(&kp.private), kp.public);
    }
}
