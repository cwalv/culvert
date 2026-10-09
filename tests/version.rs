//! The handshake payload between this build and peers of other builds: older
//! builds that send no version, and builds of another protocol.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;

use culvert::config::{Config, MuxConfig};
use culvert::forward::DialPolicy;
use culvert::hello::{Hello, Record, BUILD, PROTOCOL};
use culvert::keys;
use culvert::mux::Mux;
use culvert::secure::SecureChannel;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::{transport_router, HttpClientTransport, ServerTransport};
use culvert::transport::mem;

mod stack;
use stack::quiet;

const BOUND: Duration = Duration::from_secs(5);
const FAST: MuxConfig = MuxConfig {
    keepalive_interval_ms: 200,
    dead_peer_timeout_ms: 1_000,
    ..MuxConfig::DEFAULT
};

struct Pair {
    ours: SessionConfig,
    peer: snow::Keypair,
    us: snow::Keypair,
}

fn pair() -> Pair {
    let us = keys::generate().unwrap();
    let peer = keys::generate().unwrap();
    let tuning = Config {
        mux: FAST,
        ..Config::default()
    };
    let ours = quiet(SessionConfig::new(
        us.private.clone(),
        peer.public.clone(),
        vec![],
        Arc::new(DialPolicy::parse(&[]).unwrap()),
        tuning,
    ));
    Pair { ours, peer, us }
}

/// Runs `session::establish` as `role` against a raw peer whose handshake
/// payload is `payload`.
async fn establish_against(
    role: Role,
    payload: &[u8],
) -> (anyhow::Result<Arc<Mux>>, anyhow::Result<SecureChannel>) {
    let p = pair();
    let (a, b) = mem::duplex();
    let ours = async {
        session::establish(Box::new(a), &p.ours, role)
            .await
            .map(|s| s.mux)
    };
    let theirs = async {
        match role {
            Role::Initiator => {
                SecureChannel::responder(Box::new(b), &p.peer.private, &p.us.public, payload).await
            }
            Role::Responder => {
                SecureChannel::initiator(Box::new(b), &p.peer.private, &p.us.public, payload).await
            }
        }
    };
    timeout(BOUND, async { tokio::join!(ours, theirs) })
        .await
        .expect("handshake hung")
}

fn other_protocol() -> Vec<u8> {
    Hello {
        liveness: true,
        record: Some(Record {
            protocol: PROTOCOL + 1,
            build: "future".into(),
            transport: "mem".into(),
            window: None,
            admission: false,
            role: None,
            instance: None,
            take_over: false,
            pong: false,
            refusals: false,
        }),
    }
    .encode()
}

/// The 13a38ed/b394fb3 builds send an empty payload and never ping: accepted
/// on both sides, and never timed out.
#[tokio::test]
async fn a_peer_with_an_empty_payload_is_accepted_without_a_deadline() {
    for role in [Role::Initiator, Role::Responder] {
        let (ours, theirs) = establish_against(role, &[]).await;
        let mux = ours.expect("an unversioned peer must be accepted");
        let _peer = theirs.unwrap();
        tokio::time::sleep(Duration::from_millis(FAST.dead_peer_timeout_ms * 2)).await;
        assert!(
            !mux.is_down(),
            "{role:?}: an empty payload armed the deadline"
        );
    }
}

/// The dd24759 build sends the capability byte alone and pings: accepted,
/// and held to the dead-peer deadline.
#[tokio::test]
async fn a_peer_with_the_capability_byte_alone_is_accepted_and_held_to_the_deadline() {
    for role in [Role::Initiator, Role::Responder] {
        let (ours, theirs) = establish_against(role, &[1]).await;
        let mux = ours.expect("a capability-byte peer must be accepted");
        let _silent = theirs.unwrap();
        timeout(BOUND, mux.closed()).await.unwrap_or_else(|_| {
            panic!("{role:?}: a silent capability-byte peer was never timed out")
        });
    }
}

/// Our payload carries our version, and its byte 0 alone still announces our
/// pings to a build that reads nothing more.
#[tokio::test]
async fn the_peer_reads_our_version_and_our_capability_byte() {
    for role in [Role::Initiator, Role::Responder] {
        let (ours, theirs) = establish_against(role, &[]).await;
        let _mux = ours.unwrap();
        let theirs = theirs.unwrap();
        assert_eq!(theirs.peer_hello()[0] & 1, 1, "{role:?}");
        let ours = Hello::decode(theirs.peer_hello()).unwrap();
        let record = ours.record.unwrap();
        assert_eq!(record.protocol, PROTOCOL);
        assert_eq!(record.build, BUILD);
        assert_eq!(record.transport, "mem");
    }
}

#[tokio::test]
async fn another_protocol_is_refused_as_responder() {
    let (ours, theirs) = establish_against(Role::Responder, &other_protocol()).await;
    let msg = format!("{:#}", ours.err().expect("another protocol was accepted"));
    assert!(msg.contains("protocol mismatch"), "{msg}");
    assert!(msg.contains(&format!("protocol {}", PROTOCOL + 1)), "{msg}");
    assert!(msg.contains("build future"), "{msg}");

    let mut theirs = theirs.unwrap();
    let ended = timeout(BOUND, theirs.recv())
        .await
        .expect("the refusing side kept the transport open");
    assert!(matches!(ended, Ok(None) | Err(_)), "{ended:?}");
}

/// As initiator we learn of the mismatch from message 2, but still deliver
/// message 3 so the responder can name our protocol in its own refusal; we
/// give up once it hangs up.
#[tokio::test]
async fn another_protocol_is_refused_as_initiator_after_telling_the_responder() {
    let p = pair();
    let (a, b) = mem::duplex();
    let payload = other_protocol();
    let ours =
        tokio::spawn(
            async move { session::establish(Box::new(a), &p.ours, Role::Initiator).await },
        );
    let theirs = timeout(
        BOUND,
        SecureChannel::responder(Box::new(b), &p.peer.private, &p.us.public, &payload),
    )
    .await
    .expect("message 3 never arrived")
    .unwrap();
    let told = Hello::decode(theirs.peer_hello()).unwrap();
    assert_eq!(told.record.unwrap().protocol, PROTOCOL);

    drop(theirs);
    let res = timeout(BOUND, ours)
        .await
        .expect("initiator lingered")
        .unwrap();
    let msg = format!("{:#}", res.err().expect("another protocol was accepted"));
    assert!(msg.contains("protocol mismatch"), "{msg}");
    assert!(msg.contains(&format!("protocol {PROTOCOL}")), "{msg}");
    assert!(msg.contains(&format!("protocol {}", PROTOCOL + 1)), "{msg}");
}

/// Over sse, message 3 leaves only while the initiator's transport lives: a
/// refusing initiator still delivers it, here to a peer of another protocol
/// whose record this build cannot otherwise read.
#[tokio::test]
async fn another_protocol_is_refused_as_initiator_over_sse_after_telling_the_responder() {
    let mut p = pair();
    p.ours.tuning.session.handshake_timeout_ms = 1_000;
    let payload = [
        &[1u8][..],
        format!(r#"{{"protocol":{},"links":[]}}"#, PROTOCOL + 1).as_bytes(),
    ]
    .concat();
    let (told_tx, mut told_rx) = mpsc::unbounded_channel();
    let (key, client) = (p.peer.private.clone(), p.us.public.clone());
    let router = transport_router(&Config::DEFAULT, move |t: ServerTransport| {
        let (told_tx, key, client, payload) = (
            told_tx.clone(),
            key.clone(),
            client.clone(),
            payload.clone(),
        );
        async move {
            let told = SecureChannel::responder(Box::new(t), &key, &client, &payload)
                .await
                .map(|chan| chan.peer_hello().to_vec());
            let _ = told_tx.send(told);
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await });

    for _ in 0..10 {
        let t = HttpClientTransport::connect(&base, &p.ours.tuning)
            .await
            .unwrap();
        let cfg = p.ours.clone();
        let ours =
            tokio::spawn(
                async move { session::establish(Box::new(t), &cfg, Role::Initiator).await },
            );
        let told = timeout(BOUND, told_rx.recv())
            .await
            .expect("message 3 never arrived")
            .unwrap()
            .expect("the responder's handshake failed");
        let told = Hello::decode(&told).unwrap();
        assert_eq!(told.record.unwrap().protocol, PROTOCOL);
        let res = timeout(BOUND, ours)
            .await
            .expect("initiator lingered")
            .unwrap();
        let msg = format!("{:#}", res.err().expect("another protocol was accepted"));
        assert!(msg.contains("protocol mismatch"), "{msg}");
        assert!(msg.contains(&format!("protocol {}", PROTOCOL + 1)), "{msg}");
    }
    server.abort();
}

#[tokio::test]
async fn version_endpoint_answers() {
    let p = pair();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, serve::router("/culvert", p.ours)).await });
    let body = timeout(BOUND, async {
        reqwest::get(format!("http://{addr}/culvert/version"))
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap()
    })
    .await
    .expect("/version hung");
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["protocol"], PROTOCOL);
    assert_eq!(body["build"], BUILD);
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    server.abort();
}
