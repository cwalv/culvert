//! End-to-end forwarder test: HTTP transport + Noise + mux + forwarder, all
//! the way from a client-side Unix socket to a server-side echo Unix socket.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use culvert::config::{Config, MuxConfig};
use culvert::events::{Events, Scope, Side};
use culvert::forward::{self, DialPolicy, Endpoint, Forward, Listeners, Refusals};
use culvert::keys;
use culvert::mux::{Mux, Peer};
use culvert::secure::SecureChannel;
use culvert::transport::http::{transport_router, HttpClientTransport, ServerTransport};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

/// With `allow_echo`, the server's dial policy lists the echo socket and the
/// payload round-trips. Without it, the server must refuse the peer's dial:
/// the echo socket never sees a connection and the client stream just closes.
async fn run_test(allow_echo: bool) {
    let server_kp = keys::generate().unwrap();
    let client_kp = keys::generate().unwrap();

    let pid = std::process::id();
    let tag = if allow_echo { "allow" } else { "deny" };
    let echo_path = std::env::temp_dir().join(format!("culvert-e2e-echo-{tag}-{pid}.sock"));
    let client_path = std::env::temp_dir().join(format!("culvert-e2e-client-{tag}-{pid}.sock"));
    let _ = std::fs::remove_file(&echo_path);
    let _ = std::fs::remove_file(&client_path);

    // A tiny echo server on the "server" side: whatever it reads on a
    // connection, it writes straight back on the same connection.
    let echo_listener = UnixListener::bind(&echo_path).expect("bind echo socket");
    let echo_accepts = Arc::new(AtomicUsize::new(0));
    let echo_accepts_srv = echo_accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = echo_listener.accept().await else {
                return;
            };
            echo_accepts_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut rd, mut wr) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });

    // Server: HTTP transport router that runs the Noise responder, starts a
    // Mux, and only runs the accept side (dial what the client's Open asks
    // for — here, the echo socket — if the dial policy allows it).
    let allowed = if allow_echo {
        vec![format!("unix:{}", echo_path.to_str().unwrap())]
    } else {
        vec!["tcp:127.0.0.1:1".to_string()] // something else entirely
    };
    let policy = Arc::new(DialPolicy::parse(&allowed).unwrap());
    let server_priv = server_kp.private.clone();
    let client_pub = client_kp.public.clone();
    let router = transport_router(&Config::DEFAULT, move |t: ServerTransport| {
        let server_priv = server_priv.clone();
        let client_pub = client_pub.clone();
        let policy = policy.clone();
        async move {
            let chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                .await
                .expect("server noise handshake");
            let mux = Arc::new(Mux::start(
                chan,
                false,
                MuxConfig::DEFAULT,
                Peer::like(&MuxConfig::DEFAULT),
            ));
            let scope = Scope::new(&Arc::new(Events::to(std::io::sink())), Side::Server);
            let _ = forward::run_accept_side(
                mux,
                policy,
                Default::default(),
                &Default::default(),
                &scope,
            )
            .await;
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    // Client: connect over HTTP, Noise initiator, Mux, and a Forward that
    // exposes a local Unix socket dialing the server's echo socket.
    let base = format!("http://{addr}");
    let transport = HttpClientTransport::connect(&base, &Config::DEFAULT)
        .await
        .unwrap();
    let chan = SecureChannel::initiator(
        Box::new(transport),
        &client_kp.private,
        &server_kp.public,
        &[],
    )
    .await
    .expect("client noise handshake");
    let mux = Arc::new(Mux::start(
        chan,
        true,
        MuxConfig::DEFAULT,
        Peer::like(&MuxConfig::DEFAULT),
    ));

    let forwards = vec![Forward {
        listen: Endpoint::Unix(client_path.to_str().unwrap().to_string()),
        dial_on_peer: Endpoint::Unix(echo_path.to_str().unwrap().to_string()),
    }];
    let scope = Scope::new(&Arc::new(Events::to(std::io::sink())), Side::Client);
    let listeners = Listeners::default();
    listeners
        .bind(
            &forwards,
            &Config::DEFAULT,
            &Default::default(),
            &scope,
            Duration::ZERO,
        )
        .await
        .unwrap();
    let _published = listeners.publish(&mux, &scope, Refusals(true));

    // Wait for the client-side listener socket to actually exist before dialing it.
    for _ in 0..200 {
        if client_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(client_path.exists(), "client forward listener never bound");

    let conn = UnixStream::connect(&client_path)
        .await
        .expect("connect to client-side forward socket");

    if !allow_echo {
        // Refused: the server drops the stream, so the client side reads EOF
        // (or a reset) with no data, and nothing ever reached the echo socket.
        let (mut rd, mut wr) = conn.into_split();
        let _ = wr.write_all(b"should not be relayed").await;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), rd.read(&mut buf))
            .await
            .expect("refused stream should close, not hang")
            .unwrap_or(0);
        assert_eq!(n, 0, "refused dial relayed data back");
        assert_eq!(
            echo_accepts.load(Ordering::SeqCst),
            0,
            "a non-allowed endpoint was dialed"
        );
        let _ = std::fs::remove_file(&echo_path);
        let _ = std::fs::remove_file(&client_path);
        return;
    }

    // More than one credit window, so this exercises replenishment end to end.
    let payload: Vec<u8> = (0..(MuxConfig::DEFAULT.receive_window_bytes as usize * 2 + 1000))
        .map(|i| (i % 251) as u8)
        .collect();

    let payload_for_writer = payload.clone();
    let (mut rd, mut wr) = conn.into_split();
    let writer = tokio::spawn(async move {
        wr.write_all(&payload_for_writer).await.unwrap();
        wr.shutdown().await.unwrap();
    });

    let mut received = vec![0u8; payload.len()];
    rd.read_exact(&mut received)
        .await
        .expect("read echoed payload");

    assert_eq!(
        received, payload,
        "echoed payload did not match what was sent"
    );
    writer.await.unwrap();
    assert_eq!(echo_accepts.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_file(&echo_path);
    let _ = std::fs::remove_file(&client_path);
}

#[tokio::test]
async fn forward_e2e_echo_over_http_noise_mux() {
    tokio::time::timeout(TEST_TIMEOUT, run_test(true))
        .await
        .expect("forward_e2e test timed out");
}

#[tokio::test]
async fn forward_e2e_refuses_non_allowed_dial() {
    tokio::time::timeout(TEST_TIMEOUT, run_test(false))
        .await
        .expect("forward_e2e deny test timed out");
}
