//! Per-stream flow control against peers of each kind, played at the frame
//! level over a real handshake: builds that advertise no window (an empty
//! payload, the capability byte alone, a record without `window`) keep the
//! old contract, and a peer that advertises one gets the new one.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use culvert::config::{Config, MuxConfig};
use culvert::forward::DialPolicy;
use culvert::hello::{Hello, Record, PROTOCOL};
use culvert::keys;
use culvert::mux::{Mux, Stream};
use culvert::proto::{Frame, StreamId};
use culvert::secure::SecureChannel;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::{mem, Transport, TransportSink, TransportSource};

const BOUND: Duration = Duration::from_secs(10);

/// Pings every 100 ms, so two in a row mark a quiet sender; the peer here
/// never pings back, and is never timed out for it.
const MUX: MuxConfig = MuxConfig {
    keepalive_interval_ms: 100,
    dead_peer_timeout_ms: 600_000,
    receive_window_bytes: 1 << 20,
    credit_batch_bytes: 4_096,
    ..MuxConfig::DEFAULT
};

/// A transport that reports another name.
struct Named(Box<dyn Transport>, &'static str);

#[async_trait]
impl Transport for Named {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.0.send(msg).await
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        self.0.recv().await
    }
    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        self.0.split()
    }
    fn name(&self) -> &'static str {
        self.1
    }
}

/// Our session as initiator over a transport named `transport`, and the raw
/// responder that sent `payload`.
async fn session_against(
    payload: &[u8],
    mux: MuxConfig,
    transport: &'static str,
) -> (Arc<Mux>, SecureChannel) {
    let us = keys::generate().unwrap();
    let peer = keys::generate().unwrap();
    let cfg = SessionConfig::new(
        us.private.clone(),
        peer.public.clone(),
        vec![],
        Arc::new(DialPolicy::parse(&[]).unwrap()),
        Config {
            mux,
            ..Config::default()
        },
    );
    let (a, b) = mem::duplex();
    let ours = session::establish(
        Box::new(Named(Box::new(a), transport)),
        &cfg,
        Role::Initiator,
    );
    let theirs = SecureChannel::responder(Box::new(b), &peer.private, &us.public, payload);
    let (ours, theirs) = timeout(BOUND, async { tokio::join!(ours, theirs) })
        .await
        .expect("handshake hung");
    (ours.unwrap(), theirs.unwrap())
}

fn record(window: Option<u32>) -> Vec<u8> {
    Hello {
        liveness: true,
        record: Some(Record {
            protocol: PROTOCOL,
            build: "peer".into(),
            transport: "mem".into(),
            window,
        }),
    }
    .encode()
}

/// Payloads of builds that advertise no window.
fn unadvertised() -> [(&'static str, Vec<u8>); 3] {
    [
        ("an empty payload", vec![]),
        ("the capability byte", vec![1]),
        ("a record without a window", record(None)),
    ]
}

/// The frames the peer receives until two of our pings arrive with nothing
/// else between them, pings left out.
async fn until_quiet(peer: &mut SecureChannel) -> Vec<Frame> {
    let mut frames = vec![];
    let mut pings = 0;
    while pings < 2 {
        let bytes = timeout(BOUND, peer.recv())
            .await
            .expect("no ping arrived")
            .unwrap()
            .expect("our side hung up");
        match Frame::decode(&bytes).unwrap() {
            Frame::Ping => pings += 1,
            frame => {
                pings = 0;
                frames.push(frame);
            }
        }
    }
    frames
}

fn data_bytes(frames: &[Frame], stream: StreamId) -> usize {
    frames
        .iter()
        .map(|f| match f {
            Frame::Data { id, bytes } if *id == stream => bytes.len(),
            _ => 0,
        })
        .sum()
}

fn credits(frames: &[Frame], stream: StreamId) -> Vec<u32> {
    frames
        .iter()
        .filter_map(|f| match f {
            Frame::Credit { id, bytes } if *id == stream => Some(*bytes),
            _ => None,
        })
        .collect()
}

/// Our stream sends exactly `window` bytes ahead of the peer's credit.
async fn sends_exactly(mux: &Mux, peer: &mut SecureChannel, window: usize) {
    let mut stream = mux.open("x").await;
    let id = stream.id();
    let writer = tokio::spawn(async move {
        let _ = stream.write_all(&vec![7u8; 4 * window]).await;
        stream
    });
    assert_eq!(data_bytes(&until_quiet(peer).await, id), window);
    let more = 1_000;
    peer.send(&Frame::Credit { id, bytes: more }.encode())
        .await
        .unwrap();
    assert_eq!(data_bytes(&until_quiet(peer).await, id), more as usize);
    writer.abort();
}

#[tokio::test]
async fn a_peer_without_a_window_is_sent_the_old_window() {
    for (what, payload) in unadvertised() {
        let (mux, mut peer) = session_against(&payload, MUX, "ws").await;
        timeout(
            BOUND * 2,
            sends_exactly(&mux, &mut peer, MUX.unadvertised_window_bytes as usize),
        )
        .await
        .unwrap_or_else(|_| panic!("{what}: timed out"));
    }
}

#[tokio::test]
async fn a_peer_with_a_window_is_sent_that_window() {
    let window = 100_000;
    let (mux, mut peer) = session_against(&record(Some(window)), MUX, "ws").await;
    timeout(BOUND * 2, sends_exactly(&mux, &mut peer, window as usize))
        .await
        .expect("timed out");
}

/// The peer opens a stream to us and sends `chunks`; returns our end.
async fn peer_opens(mux: &Mux, peer: &mut SecureChannel, chunks: &[usize]) -> Stream {
    let id = 2;
    peer.send(
        &Frame::Open {
            id,
            dial: "x".into(),
        }
        .encode(),
    )
    .await
    .unwrap();
    send_data(peer, chunks).await;
    let (_, stream) = timeout(BOUND, mux.accept()).await.unwrap().unwrap();
    stream
}

async fn send_data(peer: &mut SecureChannel, chunks: &[usize]) {
    for &len in chunks {
        let frame = Frame::Data {
            id: 2,
            bytes: vec![1; len],
        };
        peer.send(&frame.encode()).await.unwrap();
    }
}

async fn read(stream: &mut Stream, len: usize) {
    let mut buf = vec![0; len];
    timeout(BOUND, stream.read_exact(&mut buf))
        .await
        .expect("read timed out")
        .expect("read failed");
}

#[tokio::test]
async fn a_peer_without_a_window_is_credited_on_every_read() {
    for (what, payload) in unadvertised() {
        let (mux, mut peer) = session_against(&payload, MUX, "ws").await;
        let mut stream = peer_opens(&mux, &mut peer, &[100, 100]).await;
        read(&mut stream, 100).await;
        assert_eq!(credits(&until_quiet(&mut peer).await, 2), [100], "{what}");
        read(&mut stream, 100).await;
        assert_eq!(credits(&until_quiet(&mut peer).await, 2), [100], "{what}");
    }
}

#[tokio::test]
async fn a_peer_with_a_window_is_credited_in_batches() {
    let (mux, mut peer) = session_against(&record(Some(1 << 20)), MUX, "ws").await;
    let batch = MUX.credit_batch_bytes as usize;
    let mut stream = peer_opens(&mux, &mut peer, &[batch - 1, 1]).await;
    read(&mut stream, batch - 1).await;
    assert_eq!(credits(&until_quiet(&mut peer).await, 2), [] as [u32; 0]);
    read(&mut stream, 1).await;
    assert_eq!(credits(&until_quiet(&mut peer).await, 2), [batch as u32]);
}

/// Past half the window outstanding, whatever is consumed goes back at once,
/// short of the batch.
#[tokio::test]
async fn credit_goes_back_once_half_the_window_is_outstanding() {
    let window = 64 * 1024;
    let cfg = MuxConfig {
        receive_window_bytes: window as u32,
        credit_batch_bytes: window as u32,
        ..MUX
    };
    let (mux, mut peer) = session_against(&record(Some(1 << 20)), cfg, "ws").await;
    let mut stream = peer_opens(&mux, &mut peer, &[window / 2]).await;
    read(&mut stream, 10).await;
    assert_eq!(credits(&until_quiet(&mut peer).await, 2), [] as [u32; 0]);
    send_data(&mut peer, &[1]).await;
    read(&mut stream, window / 2 + 1 - 10).await;
    let all = window as u32 / 2 + 1;
    assert_eq!(credits(&until_quiet(&mut peer).await, 2), [all]);
}

/// A window-aware peer that sends past our window fails its stream; a peer
/// that never read our window is not held to it.
#[tokio::test]
async fn only_a_peer_told_our_window_is_held_to_it() {
    let window = 32 * 1024;
    let cfg = MuxConfig {
        receive_window_bytes: window as u32,
        ..MUX
    };
    let chunks = [window / 2, window / 2, 1];

    let (mux, mut peer) = session_against(&record(Some(1 << 20)), cfg, "ws").await;
    let mut stream = peer_opens(&mux, &mut peer, &chunks).await;
    let mut got = vec![];
    let res = timeout(BOUND, stream.read_to_end(&mut got))
        .await
        .expect("an overrun stream hung");
    assert!(
        res.is_err(),
        "an overrun was delivered: {} bytes",
        got.len()
    );
    assert!(got.len() <= window, "{} bytes", got.len());

    for (_, payload) in unadvertised() {
        let (mux, mut peer) = session_against(&payload, cfg, "ws").await;
        let mut stream = peer_opens(&mux, &mut peer, &chunks).await;
        read(&mut stream, window + 1).await;
    }
}

/// A session advertises `transport.sse.receive_window_bytes` over sse and
/// `mux.receive_window_bytes` over anything else.
#[tokio::test]
async fn the_window_we_advertise_follows_the_transport() {
    let tuning = Config::default();
    for (transport, window) in [
        ("sse", tuning.transport.sse.receive_window_bytes),
        ("ws", tuning.mux.receive_window_bytes),
    ] {
        let (_mux, peer) = session_against(&[], tuning.mux, transport).await;
        let ours = Hello::decode(peer.peer_hello()).unwrap();
        assert_eq!(ours.mux_peer().window, Some(window), "{transport}");
    }
    assert_ne!(
        tuning.transport.sse.receive_window_bytes,
        tuning.mux.receive_window_bytes
    );
}
