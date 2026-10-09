//! Alone in its binary: it sets the process umask, which no other test may
//! see change.

use std::os::unix::fs::PermissionsExt;

use culvert::config::ControlConfig;
use culvert::control::ControlSocket;

/// The control socket is 0770 whatever the umask: never wider, so only its
/// owner and its group can connect, and never narrower, so its group can.
#[tokio::test]
async fn the_control_socket_is_0770_under_any_umask() {
    let dir = std::env::temp_dir().join(format!("culvert-ctl-umask-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for umask in [0o000, 0o022, 0o077] {
        let path = dir.join("c.ctl");
        // SAFETY: umask only swaps the process's file-creation mask.
        let before = unsafe { libc::umask(umask) };
        let bound = ControlSocket::bind(&ControlConfig {
            socket: path.display().to_string(),
            ..ControlConfig::DEFAULT
        });
        unsafe { libc::umask(before) };
        let socket = bound.unwrap().unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o770, "umask {umask:o}: {mode:o}");
        drop(socket);
    }
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "left files behind"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
