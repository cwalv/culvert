use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use snow::{Builder, Keypair};

use crate::cli::KeygenArgs;
use crate::secure::NOISE_PARAMS;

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

    fs::write(&key_path, STANDARD.encode(&kp.private))
        .with_context(|| format!("write {key_path}"))?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 600 {key_path}"))?;
    fs::write(&pub_path, STANDARD.encode(&kp.public))
        .with_context(|| format!("write {pub_path}"))?;

    println!("wrote {key_path} (private, 0600) and {pub_path} (public)");
    println!("public key: {}", STANDARD.encode(&kp.public));
    Ok(())
}

/// Load a base64-encoded key (private or public) from a file.
pub fn load_key(path: &Path) -> Result<Vec<u8>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes = STANDARD
        .decode(text.trim())
        .with_context(|| format!("base64-decode {}", path.display()))?;
    Ok(bytes)
}

pub fn load_secret(path: &Path) -> Result<Vec<u8>> {
    load_key(path)
}

pub fn load_public(path: &Path) -> Result<Vec<u8>> {
    load_key(path)
}

/// Characters of a public key's base64 that name it in logs and events.
const FINGERPRINT_CHARS: usize = 16;

/// Names a public key: the start of its base64, as in its `.pub` file.
pub fn fingerprint(public: &[u8]) -> String {
    let mut text = STANDARD.encode(public);
    text.truncate(FINGERPRINT_CHARS);
    text
}
