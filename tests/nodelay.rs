//! `TCP_NODELAY` on every TCP socket a session holds: the link on both ends
//! and forwarded `tcp:` sockets on both ends. All of them live in this
//! process, so the test reads the option off each one by its address.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};

use culvert::config::Config;
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::keys;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::HttpClientTransport;
use culvert::transport::ws::WsClientTransport;
use culvert::transport::Transport;

const BOUND: Duration = Duration::from_secs(10);

fn free_port() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("127.0.0.1:{port}")
}

async fn echo_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = sock.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    addr
}

async fn echo_through(listen: &str) -> TcpStream {
    let deadline = Instant::now() + BOUND;
    let mut sock = loop {
        match TcpStream::connect(listen).await {
            Ok(s) => break s,
            Err(e) => assert!(Instant::now() < deadline, "connect {listen}: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    sock.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    timeout(BOUND, sock.read_exact(&mut got))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(&got, b"ping");
    sock
}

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
fn sockets(locals: &[SocketAddr], peers: &[SocketAddr]) -> Vec<(SocketAddr, SocketAddr, bool)> {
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

#[derive(Clone, Copy, Debug)]
enum Kind {
    Ws,
    Sse,
}

/// A ws or sse session with a `tcp:` forward each way to an echo target;
/// returns the sockets the session holds once both forwards carried bytes.
async fn session_sockets(kind: Kind, tuning: Config) -> Vec<(SocketAddr, SocketAddr, bool)> {
    let server_keys = keys::generate().unwrap();
    let client_keys = keys::generate().unwrap();
    let target = echo_target().await;
    let target_spec = format!("tcp:{target}");
    let policy = Arc::new(DialPolicy::parse(std::slice::from_ref(&target_spec)).unwrap());
    let forward = |listen: &str| Forward {
        listen: Endpoint::Tcp(listen.to_string()),
        dial_on_peer: Endpoint::Tcp(target.to_string()),
    };
    let (rev, fwd) = (free_port(), free_port());

    let server_cfg = SessionConfig::new(
        server_keys.private.clone(),
        client_keys.public.clone(),
        vec![forward(&rev)],
        policy.clone(),
        tuning.clone(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let link = tuning.transport.clone();
    let serving =
        tokio::spawn(
            async move { serve::listen(listener, serve::router("", server_cfg), &link).await },
        );

    let client_cfg = SessionConfig::new(
        client_keys.private,
        server_keys.public,
        vec![forward(&fwd)],
        policy,
        tuning,
    );
    let url = format!("http://{server}");
    let client = tokio::spawn(async move {
        let t: Box<dyn Transport> = match kind {
            Kind::Ws => Box::new(WsClientTransport::connect(&url, &client_cfg.tuning).await?),
            Kind::Sse => Box::new(HttpClientTransport::connect(&url, &client_cfg.tuning).await?),
        };
        let mux = session::establish(t, &client_cfg, Role::Initiator).await?;
        session::run(mux, &client_cfg, std::future::pending()).await
    });

    let _fwd_conn = echo_through(&fwd).await;
    let _rev_conn = echo_through(&rev).await;
    let locals = [server, fwd.parse().unwrap(), rev.parse().unwrap()];
    let found = sockets(&locals, &[server, target]);
    client.abort();
    serving.abort();
    found
}

/// The link on each end, a dialed target socket on each end and an accepted
/// forward socket on each end.
const SESSION_SOCKETS: usize = 6;

async fn check(kind: Kind, on: bool) {
    let mut tuning = Config::default();
    tuning.transport.tcp_nodelay = on;
    tuning.forward.tcp_nodelay = on;
    let found = timeout(BOUND * 2, session_sockets(kind, tuning))
        .await
        .expect("session timed out");
    assert!(
        found.len() >= SESSION_SOCKETS,
        "{kind:?}: expected at least {SESSION_SOCKETS} sockets, found {found:?}"
    );
    for (local, peer, nodelay) in &found {
        assert_eq!(
            *nodelay, on,
            "{kind:?}: socket {local} -> {peer} has TCP_NODELAY {nodelay}, configured {on}"
        );
    }
}

#[tokio::test]
async fn every_ws_session_socket_sets_nodelay() {
    check(Kind::Ws, true).await;
}

#[tokio::test]
async fn every_sse_session_socket_sets_nodelay() {
    check(Kind::Sse, true).await;
}

#[tokio::test]
async fn nodelay_follows_the_config() {
    check(Kind::Ws, false).await;
    check(Kind::Sse, false).await;
}
