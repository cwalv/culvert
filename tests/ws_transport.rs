//! WebSocket transport integration tests, driven through the real stack
//! (`WsClientTransport`/`ws_router` + `SecureChannel` + `Mux`), not just the
//! transport layer in isolation:
//!
//! - a full-duplex bulk transfer crossing the mux credit window in both
//!   directions at once, mirroring `mux::tests::bidirectional_throughput_does_not_deadlock`
//!   but over a real WebSocket connection instead of an in-memory pair, and
//! - `connect`'s `auto` transport negotiation falling back to SSE/POST when
//!   the WS route is unreachable.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use culvert::config::{Config, MuxConfig};
use culvert::keys;
use culvert::mux::{Mux, Stream};
use culvert::secure::SecureChannel;
use culvert::transport::http::{transport_router, HttpClientTransport, ServerTransport};
use culvert::transport::ws::{ws_router, WsClientTransport, WsServerTransport};
use culvert::transport::Transport;

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Drive one side of a full-duplex stream: write `to_send` and concurrently
/// read `expect_len` bytes back, returning what was read. Mirrors the private
/// helper of the same name in `mux.rs`'s own tests.
async fn duplex(stream: Stream, to_send: Vec<u8>, expect_len: usize) -> Vec<u8> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        wr.write_all(&to_send).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut got = vec![0u8; expect_len];
    rd.read_exact(&mut got).await.unwrap();
    writer.await.unwrap();
    got
}

/// Full-duplex bulk transfer over a real WS connection: both sides write a
/// payload several times the mux credit window at the same time while
/// reading the other's. This is the WS-transport analogue of
/// `duplex_over_credit_window_survives_transport_latency` — proof that a real
/// WebSocket, not just the in-memory transport, keeps the mux's decoupled
/// send/receive genuinely full-duplex (no head-of-line blocking).
#[tokio::test]
async fn bulk_bidirectional_transfer_over_ws() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let server_kp = keys::generate().unwrap();
        let client_kp = keys::generate().unwrap();

        let s2c: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize * 3 + 456))
            .map(|i| ((i * 7) % 251) as u8)
            .collect();
        let c2s: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c_len = s2c.len();
        let c2s_len = c2s.len();
        let c2s_expected = c2s.clone();
        let s2c_expected = s2c.clone();

        let (result_tx, result_rx) = oneshot::channel();
        let result_tx = Arc::new(std::sync::Mutex::new(Some(result_tx)));
        let server_priv = server_kp.private.clone();
        let client_pub = client_kp.public.clone();
        let router = ws_router(&Config::DEFAULT, move |t: WsServerTransport| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            let s2c = s2c.clone();
            let result_tx = result_tx.clone();
            async move {
                let chan = SecureChannel::responder(
                    Box::new(t),
                    &server_priv,
                    &client_pub,
                    culvert::mux::HELLO,
                )
                .await
                .expect("server noise handshake");
                let mux = Arc::new(Mux::start(chan, false, MuxConfig::DEFAULT));
                let (_dial, server_stream) = mux.accept().await.expect("accept stream");
                let got_c2s = duplex(server_stream, s2c, c2s_len).await;
                let _ = result_tx.lock().unwrap().take().unwrap().send(got_c2s);
            }
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let base = format!("http://{addr}");
        let transport = WsClientTransport::connect(&base, &Config::DEFAULT)
            .await
            .expect("ws connect");
        let chan = SecureChannel::initiator(
            Box::new(transport),
            &client_kp.private,
            &server_kp.public,
            culvert::mux::HELLO,
        )
        .await
        .expect("client noise handshake");
        let mux = Arc::new(Mux::start(chan, true, MuxConfig::DEFAULT));

        let client_stream = mux.open("duplex").await;
        let got_s2c = duplex(client_stream, c2s, s2c_len).await;
        assert_eq!(
            got_s2c, s2c_expected,
            "server->client stream intact over ws"
        );

        let got_c2s = result_rx.await.expect("server task result");
        assert_eq!(
            got_c2s, c2s_expected,
            "client->server stream intact over ws"
        );
    })
    .await
    .expect("bulk_bidirectional_transfer_over_ws timed out");
}

/// `connect --transport auto` tries WS first; when the WS route is
/// unreachable (here: a server that only exposes `/poll`+`/push`, i.e. a `GET
/// /ws` 404s and the handshake never upgrades) it falls back to SSE/POST and
/// the session still completes. Mirrors the negotiation logic in `connect::run`.
#[tokio::test]
async fn auto_transport_falls_back_to_sse_when_ws_unreachable() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let server_kp = keys::generate().unwrap();
        let client_kp = keys::generate().unwrap();

        // A server exposing ONLY /poll+/push (no /ws route at all).
        let server_priv = server_kp.private.clone();
        let client_pub = client_kp.public.clone();
        let router = transport_router(&Config::DEFAULT, move |t: ServerTransport| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let mut chan =
                    SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                        .await
                        .expect("server noise handshake");
                if let Some(msg) = chan.recv().await.unwrap() {
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&msg);
                    chan.send(&reply).await.unwrap();
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let base = format!("http://{addr}");

        // The same negotiation `connect::run` performs for `--transport auto`.
        let transport: Box<dyn Transport> =
            match WsClientTransport::connect(&base, &Config::DEFAULT).await {
                Ok(t) => Box::new(t),
                Err(_) => Box::new(
                    HttpClientTransport::connect(&base, &Config::DEFAULT)
                        .await
                        .expect("sse fallback connect"),
                ),
            };

        let mut chan =
            SecureChannel::initiator(transport, &client_kp.private, &server_kp.public, &[])
                .await
                .expect("client noise handshake");
        chan.send(b"hi over fallback").await.unwrap();
        let reply = chan.recv().await.unwrap().unwrap();
        assert_eq!(reply, b"echo:hi over fallback");
    })
    .await
    .expect("auto_transport_falls_back_to_sse_when_ws_unreachable timed out");
}
