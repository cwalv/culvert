//! What an unauthenticated client can make the server hold: the size of one
//! message and the number of `/poll` sessions awaiting a handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use reqwest::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use culvert::config::Config;
use culvert::forward::DialPolicy;
use culvert::keys;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::HttpClientTransport;

mod stack;
use stack::quiet;

const BOUND: Duration = Duration::from_secs(5);

struct Keys {
    server: snow::Keypair,
    client: snow::Keypair,
}

fn keys() -> Keys {
    Keys {
        server: keys::generate().unwrap(),
        client: keys::generate().unwrap(),
    }
}

fn session_cfg(ours: &snow::Keypair, peer: &snow::Keypair, tuning: Config) -> SessionConfig {
    quiet(SessionConfig::new(
        ours.private.clone(),
        peer.public.clone(),
        vec![],
        Arc::new(DialPolicy::parse(&[]).unwrap()),
        tuning,
    ))
}

async fn spawn_server(k: &Keys, tuning: Config) -> SocketAddr {
    let cfg = session_cfg(&k.server, &k.client, tuning);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let link = cfg.tuning.transport.clone();
    tokio::spawn(async move { serve::listen(listener, serve::router("", cfg), &link).await });
    addr
}

/// A WebSocket frame header announcing a payload over the limit fails the
/// socket at once, before the payload (or the handshake deadline) arrives.
#[tokio::test]
async fn ws_frame_announced_over_the_limit_is_refused_before_its_payload() {
    let k = keys();
    let server = spawn_server(&k, Config::default()).await;
    let tcp = tokio::net::TcpStream::connect(server).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{server}/ws"), tcp)
        .await
        .unwrap();
    let raw = ws.get_mut();
    let announced = u64::from(Config::DEFAULT.transport.max_message_bytes) * 8;
    let mut header = vec![0x82, 0x80 | 127];
    header.extend_from_slice(&announced.to_be_bytes());
    header.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    raw.write_all(&header).await.unwrap();
    raw.write_all(&[0u8; 1024]).await.unwrap();

    let mut buf = [0u8; 256];
    let closed = timeout(BOUND, async {
        loop {
            match raw.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => continue,
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "the server kept reading an oversized frame's payload"
    );
}

/// A `/push` body over the limit is refused without reaching the session.
#[tokio::test]
async fn push_body_over_the_limit_is_refused() {
    let k = keys();
    let server = spawn_server(&k, Config::default()).await;
    let http = reqwest::Client::new();
    let poll = timeout(
        BOUND,
        http.get(format!("http://{server}/poll?sid=big&ack=0"))
            .send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(poll.status(), StatusCode::OK);

    let limit = Config::DEFAULT.transport.max_message_bytes as usize;
    let push = |len: usize| {
        http.post(format!("http://{server}/push?sid=big"))
            .body(vec![0u8; len])
            .send()
    };
    let refused = timeout(BOUND, push(limit + 1)).await.unwrap().unwrap();
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let taken = timeout(BOUND, push(limit)).await.unwrap().unwrap();
    assert_eq!(taken.status(), StatusCode::OK);
}

fn capped(max_unauthenticated: u32) -> Config {
    let mut tuning = Config::default();
    tuning.transport.sse.max_unauthenticated_sessions = max_unauthenticated;
    tuning
}

async fn poll(server: SocketAddr, sid: &str) -> reqwest::Response {
    timeout(
        BOUND,
        reqwest::get(format!("http://{server}/poll?sid={sid}&ack=0")),
    )
    .await
    .expect("/poll hung")
    .unwrap()
}

#[tokio::test]
async fn unauthenticated_sse_sessions_beyond_the_cap_are_refused() {
    let k = keys();
    let server = spawn_server(&k, capped(2)).await;
    let a = poll(server, "a").await;
    let b = poll(server, "b").await;
    assert_eq!(a.status(), StatusCode::OK);
    assert_eq!(b.status(), StatusCode::OK);
    assert_eq!(
        poll(server, "c").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Re-attaching a session it already holds starts none.
    assert_eq!(poll(server, "a").await.status(), StatusCode::OK);
    drop((a, b));
}

/// A session that never authenticates gives its slot back once the
/// handshake deadline drops it.
#[tokio::test]
async fn an_expired_unauthenticated_session_frees_its_slot() {
    let k = keys();
    let mut tuning = capped(1);
    tuning.session.handshake_timeout_ms = 500;
    let server = spawn_server(&k, tuning).await;
    let mute = poll(server, "mute").await;
    assert_eq!(mute.status(), StatusCode::OK);
    assert_eq!(
        poll(server, "next").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    let mut stream = mute.bytes_stream();
    timeout(BOUND, async {
        while let Some(Ok(_)) = stream.next().await {}
    })
    .await
    .expect("the mute session outlived its handshake deadline");
    assert_eq!(poll(server, "next").await.status(), StatusCode::OK);
}

/// An authenticated session no longer counts against the cap.
#[tokio::test]
async fn an_authenticated_session_frees_its_slot() {
    let k = keys();
    let server = spawn_server(&k, capped(1)).await;
    let client = session_cfg(&k.client, &k.server, Config::default());
    let t = HttpClientTransport::connect(&format!("http://{server}"), &client.tuning)
        .await
        .unwrap();
    let mux = timeout(
        BOUND,
        session::establish(Box::new(t), &client, Role::Initiator),
    )
    .await
    .expect("handshake hung")
    .expect("handshake failed")
    .mux;

    // The server authenticated us before it answers any frame: one refused
    // dial is a round trip past that point.
    let mut probe = mux.open("unix:/nonexistent").await;
    let mut buf = [0u8; 1];
    let _ = timeout(BOUND, probe.read(&mut buf))
        .await
        .expect("the server never answered the probe");
    assert_eq!(poll(server, "after").await.status(), StatusCode::OK);
    assert!(!mux.is_down());
}
