//! Reads `TCP_NODELAY` off this process's own sockets, found by address.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::RawFd;

fn v4(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    if libc::c_int::from(storage.ss_family) != libc::AF_INET {
        return None;
    }
    // SAFETY: an AF_INET address is a sockaddr_in.
    let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
    Some(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
        u16::from_be(sin.sin_port),
    )))
}

fn addr_of(
    fd: RawFd,
    get: unsafe extern "C" fn(
        libc::c_int,
        *mut libc::sockaddr,
        *mut libc::socklen_t,
    ) -> libc::c_int,
) -> Option<SocketAddr> {
    // SAFETY: storage is large enough for any address and len says so.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if get(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) != 0 {
            return None;
        }
        v4(&storage)
    }
}

fn nodelay(fd: RawFd) -> bool {
    let mut on: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: on and len describe a c_int.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &mut on as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt TCP_NODELAY on fd {fd}");
    on != 0
}

/// Every connected TCP socket in this process whose local address is one of
/// `locals` or whose peer is one of `peers`, with its `TCP_NODELAY`.
pub fn sockets(locals: &[SocketAddr], peers: &[SocketAddr]) -> Vec<(SocketAddr, SocketAddr, bool)> {
    let mut found = vec![];
    for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<RawFd>() else {
            continue;
        };
        let (Some(local), Some(peer)) = (
            addr_of(fd, libc::getsockname),
            addr_of(fd, libc::getpeername),
        ) else {
            continue;
        };
        if locals.contains(&local) || peers.contains(&peer) {
            found.push((local, peer, nodelay(fd)));
        }
    }
    found
}
