//! Alone in its binary: it sets the process umask, which no other test may
//! see change.

use std::os::unix::fs::PermissionsExt;

/// A private file is owner-only from the moment it exists, whatever the
/// umask: created that way, not narrowed afterwards.
#[test]
fn a_private_file_is_created_owner_only_under_any_umask() {
    let dir = std::env::temp_dir().join(format!("culvert-umask-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (umask, name) in [(0o000, "open.key"), (0o077, "closed.key")] {
        // SAFETY: umask only swaps the process's file-creation mask.
        let before = unsafe { libc::umask(umask) };
        let created = culvert::keys::create_private(&dir.join(name));
        unsafe { libc::umask(before) };
        let mode = created.unwrap().metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "umask {umask:o}: {mode:o}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
