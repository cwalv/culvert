//! Stamps the binary with its build id: `CULVERT_BUILD` from the environment,
//! else the git commit of the repository this crate is the root of, else
//! "unknown".

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    Some(text.trim().to_string()).filter(|s| !s.is_empty())
}

/// Reruns this script when the file at `path` (resolved in git's directory)
/// changes; a path that does not exist cannot be watched.
fn watch(dir: &Path, path: &str) {
    let resolved = git(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-path", path],
    );
    if let Some(resolved) = resolved.filter(|p| Path::new(p).exists()) {
        println!("cargo:rerun-if-changed={resolved}");
    }
}

fn commit(dir: &Path) -> Option<String> {
    // A source tree outside any checkout of its own (an extracted archive)
    // would otherwise take the commit of whatever repository encloses it.
    let top = PathBuf::from(git(dir, &["rev-parse", "--show-toplevel"])?);
    if top.canonicalize().ok()? != dir.canonicalize().ok()? {
        return None;
    }
    watch(dir, "HEAD");
    // Every commit, checkout and reset appends to a reflog, even when the
    // branch's ref is packed and its loose file does not exist yet.
    watch(dir, "logs/HEAD");
    if let Some(branch) = git(dir, &["symbolic-ref", "-q", "HEAD"]) {
        watch(dir, &branch);
        watch(dir, &format!("logs/{branch}"));
    }
    watch(dir, "packed-refs");
    watch(dir, "reftable");
    git(dir, &["rev-parse", "--short=12", "HEAD"])
}

fn main() {
    println!("cargo:rerun-if-env-changed=CULVERT_BUILD");
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let build = std::env::var("CULVERT_BUILD")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| commit(&dir))
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=CULVERT_BUILD={build}");
}
