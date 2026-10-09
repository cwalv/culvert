//! Forward listeners belong to the process, not the session: bound once the
//! first session is admitted, they take connections through reconnects,
//! and a path that cannot be bound fails a client at once but costs a server
//! only that forward.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{timeout, Instant};

use culvert::cli::TransportKind;
use culvert::config::{Config, MuxConfig};
use culvert::connect;
use culvert::events::{Cause, Event, Kind};
use culvert::faultproxy::FaultProxy;
use culvert::forward::{Endpoint, Forward};
use culvert::session::SessionConfig;

mod stack;
use stack::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(40);
const FAST: MuxConfig = MuxConfig {
    keepalive_interval_ms: 200,
    dead_peer_timeout_ms: 1_000,
    ..MuxConfig::DEFAULT
};

fn tuning() -> Config {
    let mut cfg = Config {
        mux: FAST,
        ..Config::default()
    };
    cfg.reconnect.backoff_initial_ms = 50;
    cfg.reconnect.backoff_max_ms = 200;
    cfg
}

async fn next(rx: &mut UnboundedReceiver<Event>, kind: Kind) -> Event {
    timeout(BOUND, async {
        loop {
            let e = rx.recv().await.expect("the events sink is gone");
            if e.event == kind {
                return e;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind:?} within {BOUND:?}"))
}

fn dial_loop(url: String, cfg: SessionConfig) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move { connect::dial_loop(&url, TransportKind::Ws, &cfg).await })
}

/// A connection made while the client is between sessions is held, not
/// refused, and relayed once the next session is up.
#[tokio::test]
async fn a_connection_in_a_reconnect_gap_waits_for_the_next_session() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("gap");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let local = fx.path("local.sock");
        let mut client = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client.tuning = tuning();
        client.tuning.reconnect.backoff_initial_ms = 1_000;
        let mut c = client.events.subscribe();
        let task = dial_loop(proxy.url(), client);

        next(&mut c, Kind::SessionUp).await;
        let mut before = connect_unix(&local).await;
        assert_echo(&mut before, b"first session").await;

        proxy.cut();
        next(&mut c, Kind::SessionDown).await;
        let mut held = tokio::net::UnixStream::connect(&local)
            .await
            .expect("a connection in the reconnect gap was refused");
        held.write_all(b"sent in the gap").await.unwrap();
        next(&mut c, Kind::SessionUp).await;
        let mut got = [0u8; 15];
        timeout(BOUND, held.read_exact(&mut got))
            .await
            .expect("the held connection was never relayed")
            .unwrap();
        assert_eq!(&got, b"sent in the gap");
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// With no session coming, a held connection is closed after
/// `forward.session_wait_ms`, not before.
#[tokio::test]
async fn a_held_connection_is_closed_when_no_session_comes() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("gap-wait");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let local = fx.path("local.sock");
        let wait = Duration::from_millis(600);
        let mut client = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client.tuning = tuning();
        client.tuning.forward.session_wait_ms = wait.as_millis() as u64;
        let mut c = client.events.subscribe();
        let task = dial_loop(proxy.url(), client);

        next(&mut c, Kind::SessionUp).await;
        proxy.freeze();
        proxy.cut();
        next(&mut c, Kind::SessionDown).await;
        let started = Instant::now();
        let mut held = tokio::net::UnixStream::connect(&local).await.unwrap();
        let mut buf = [0u8; 8];
        let read = timeout(BOUND, held.read(&mut buf))
            .await
            .expect("a held connection outlived the wait");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        let after = started.elapsed();
        assert!(
            after >= wait - Duration::from_millis(50),
            "closed after {after:?}"
        );
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A regular file in a directory this process cannot write, so its path can
/// be neither unlinked nor bound; writable again once dropped.
struct Stuck {
    dir: std::path::PathBuf,
    path: std::path::PathBuf,
}

impl Stuck {
    fn new(dir: &Path) -> Stuck {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("x.sock");
        std::fs::write(&path, b"not a socket").unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        Stuck {
            dir: dir.to_path_buf(),
            path,
        }
    }
}

impl Drop for Stuck {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o755));
    }
}

fn uid_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().uid()
}

/// A client whose forward cannot be bound stops at once, saying which path
/// and who owns what is there, instead of redialing forever.
#[tokio::test]
async fn a_client_forward_that_cannot_bind_ends_connect() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("bind-client");
        let echo = fx.path("echo.sock");
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let stuck = Stuck::new(&fx.path("ro"));
        let mut client = fx.client_cfg(vec![unix_forward(&stuck.path, &echo)], &[]);
        client.tuning = tuning();
        let res = timeout(BOUND, dial_loop(format!("http://{addr}"), client))
            .await
            .expect("connect kept redialing")
            .unwrap();
        let err = format!("{:#}", res.expect_err("connect went on"));
        assert!(err.contains(&stuck.path.display().to_string()), "{err}");
        assert!(
            err.contains(&format!("owned by uid {}", uid_of(&stuck.path))),
            "{err}"
        );
    })
    .await
    .expect("test timed out");
}

/// A server forward that cannot be bound is reported with its path and
/// owner and costs only that forward: the session and the other forwards
/// run, and the next session binds it once the path is free.
#[tokio::test]
async fn a_server_forward_that_cannot_bind_costs_only_that_forward() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("bind-server");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let stuck = Stuck::new(&fx.path("ro"));
        let fine = fx.path("fine.sock");
        let mut server = fx.server_cfg(
            vec![unix_forward(&stuck.path, &echo), unix_forward(&fine, &echo)],
            &[],
        );
        server.tuning = tuning();
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let mut client = fx.client_cfg(vec![], &[&echo]);
        client.tuning = tuning();
        let task = dial_loop(proxy.url(), client);

        let failed = next(&mut s, Kind::ForwardBindFailed).await;
        let listen = Endpoint::Unix(stuck.path.display().to_string()).to_spec();
        assert_eq!(failed.listen.as_deref(), Some(listen.as_str()));
        assert_eq!(failed.cause, Some(Cause::ForwardFailed));
        let reason = failed.reason.unwrap();
        assert!(
            reason.contains(&stuck.path.display().to_string()),
            "{reason}"
        );
        assert!(
            reason.contains(&format!("owned by uid {}", uid_of(&stuck.path))),
            "{reason}"
        );
        let mut through = connect_unix(&fine).await;
        assert_echo(&mut through, b"the other forward runs").await;
        assert!(!task.is_finished());

        let path = stuck.path.clone();
        drop(stuck);
        std::fs::remove_file(&path).unwrap();
        proxy.cut();
        let mut freed = connect_unix(&path).await;
        assert_echo(&mut freed, b"bound by the next session").await;
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A TCP forward is bound once for the process: a reconnect does not
/// release and rebind it.
#[tokio::test]
async fn a_reconnect_keeps_the_same_listener() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("keep");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let listen = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let forward = Forward {
            listen: Endpoint::Tcp(listen.clone()),
            dial_on_peer: unix(&echo),
        };
        let mut client = fx.client_cfg(vec![forward], &[]);
        client.tuning = tuning();
        let mut c = client.events.subscribe();
        let task = dial_loop(proxy.url(), client);

        next(&mut c, Kind::ForwardBound).await;
        let mut sock = connect_tcp(&listen).await;
        assert_echo(&mut sock, b"one").await;
        proxy.cut();
        let mut events = Vec::new();
        timeout(BOUND, async {
            while let Some(e) = c.recv().await {
                events.push(e.event);
                if e.event == Kind::SessionUp {
                    return;
                }
            }
        })
        .await
        .expect("no second session");
        assert!(events.contains(&Kind::SessionDown), "{events:?}");
        assert!(
            !events.contains(&Kind::ForwardUnbound) && !events.contains(&Kind::ForwardBound),
            "{events:?}"
        );
        let mut again = connect_tcp(&listen).await;
        assert_echo(&mut again, b"two").await;
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A free loopback TCP address.
fn free_tcp() -> String {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string()
}

fn tcp_forward(listen: &str, echo: &Path) -> Forward {
    Forward {
        listen: Endpoint::Tcp(listen.to_string()),
        dial_on_peer: unix(echo),
    }
}

/// A client taking over another on the same host, both forwarding the same
/// TCP port, gets the port once the one it bumped lets go of it, rather
/// than failing on the bind.
#[tokio::test]
async fn a_take_over_on_the_same_host_gets_the_tcp_forward() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("tko-tcp");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let listen = free_tcp();
        let mut a = fx.client_cfg(vec![tcp_forward(&listen, &echo)], &[]);
        a.tuning = tuning();
        let mut a_ev = a.events.subscribe();
        let a_task = dial_loop(format!("http://{addr}"), a);
        next(&mut a_ev, Kind::ForwardBound).await;

        let mut b = fx.client_cfg(vec![tcp_forward(&listen, &echo)], &[]);
        b.tuning = tuning();
        b.tuning.session.take_over = true;
        let mut b_ev = b.events.subscribe();
        let b_task = dial_loop(format!("http://{addr}"), b);
        next(&mut a_ev, Kind::ForwardUnbound).await;
        next(&mut b_ev, Kind::ForwardBound).await;
        let mut sock = connect_tcp(&listen).await;
        assert_echo(&mut sock, b"via the newcomer").await;
        assert!(!b_task.is_finished(), "{:?}", b_task.await);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test timed out");
}

/// An incumbent cut off from the server never hears it was taken over; once
/// it is back and refused, it lets go of its TCP forward for the newcomer
/// on the same host.
#[tokio::test]
async fn a_refused_client_lets_go_of_its_tcp_forward() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("refused-tcp");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let listen = free_tcp();
        let mut a = fx.client_cfg(vec![tcp_forward(&listen, &echo)], &[]);
        a.tuning = tuning();
        let mut a_ev = a.events.subscribe();
        let a_task = dial_loop(proxy.url(), a);
        next(&mut a_ev, Kind::ForwardBound).await;

        proxy.freeze();
        let mut b = fx.client_cfg(vec![tcp_forward(&listen, &echo)], &[]);
        b.tuning = tuning();
        b.tuning.session.take_over = true;
        let mut b_ev = b.events.subscribe();
        let b_task = dial_loop(format!("http://{addr}"), b);
        next(&mut b_ev, Kind::SessionUp).await;
        next(&mut a_ev, Kind::SessionDown).await;
        proxy.thaw();
        let refused = next(&mut a_ev, Kind::SessionDown).await;
        assert_eq!(refused.cause, Some(Cause::Refused), "{refused:#?}");
        next(&mut b_ev, Kind::ForwardBound).await;
        let mut sock = connect_tcp(&listen).await;
        assert_echo(&mut sock, b"via the newcomer").await;
        assert!(!b_task.is_finished(), "{:?}", b_task.await);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test timed out");
}

/// A client that lets go of a unix path another client on this host has
/// since bound there leaves that client's socket file alone.
#[tokio::test]
async fn a_bumped_client_leaves_the_newcomers_socket_file() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("keep-file");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let shared = fx.path("shared.sock");
        let mut a = fx.client_cfg(vec![unix_forward(&shared, &echo)], &[]);
        a.tuning = tuning();
        let mut a_ev = a.events.subscribe();
        let a_task = dial_loop(proxy.url(), a);
        next(&mut a_ev, Kind::ForwardBound).await;

        proxy.freeze();
        let mut b = fx.client_cfg(vec![unix_forward(&shared, &echo)], &[]);
        b.tuning = tuning();
        b.tuning.session.take_over = true;
        let mut b_ev = b.events.subscribe();
        let b_task = dial_loop(format!("http://{addr}"), b);
        next(&mut b_ev, Kind::ForwardBound).await;
        a_task.abort();
        let _ = a_task.await;
        next(&mut a_ev, Kind::ForwardUnbound).await;
        let mut sock = tokio::net::UnixStream::connect(&shared)
            .await
            .expect("the bumped client removed the newcomer's socket file");
        assert_echo(&mut sock, b"via the newcomer").await;
        b_task.abort();
    })
    .await
    .expect("test timed out");
}
