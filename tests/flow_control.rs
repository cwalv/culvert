//! Per-stream flow control against peers of each kind, played at the frame
//! level over a real handshake: builds that advertise no window (an empty
//! payload, the capability byte alone, a record without `window`) are sent
//! the old window and credited as before, and a peer that advertises one
//! gets the new contract. Credit short of a chunk is spent at once toward
//! every peer.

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

mod stack;
use stack::quiet;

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
    let cfg = quiet(SessionConfig::new(
        us.private.clone(),
        peer.public.clone(),
        vec![],
        Arc::new(DialPolicy::parse(&[]).unwrap()),
        Config {
            mux,
            ..Config::default()
        },
    ));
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
    (ours.unwrap().mux, theirs.unwrap())
}

fn record(window: Option<u32>) -> Vec<u8> {
    Hello {
        liveness: true,
        record: Some(Record {
            protocol: PROTOCOL,
            build: "peer".into(),
            transport: "mem".into(),
            window,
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

/// Opens a stream that has more to send than `window` and checks that
/// exactly `window` bytes reach the peer before it grants credit.
async fn fills_exactly(
    mux: &Mux,
    peer: &mut SecureChannel,
    window: usize,
) -> (StreamId, tokio::task::JoinHandle<Stream>) {
    let mut stream = mux.open("x").await;
    let id = stream.id();
    let writer = tokio::spawn(async move {
        let _ = stream.write_all(&vec![7u8; 4 * window]).await;
        stream
    });
    assert_eq!(data_bytes(&until_quiet(peer).await, id), window);
    (id, writer)
}

#[tokio::test]
async fn a_peer_without_a_window_is_sent_the_old_window() {
    for (what, payload) in unadvertised() {
        let (mux, mut peer) = session_against(&payload, MUX, "ws").await;
        let window = MUX.unadvertised_window_bytes as usize;
        let (_, writer) = timeout(BOUND * 2, fills_exactly(&mux, &mut peer, window))
            .await
            .unwrap_or_else(|_| panic!("{what}: timed out"));
        writer.abort();
    }
}

#[tokio::test]
async fn a_peer_with_a_window_is_sent_that_window() {
    let window = 100_000;
    let (mux, mut peer) = session_against(&record(Some(window)), MUX, "ws").await;
    let (_, writer) = timeout(BOUND * 2, fills_exactly(&mux, &mut peer, window as usize))
        .await
        .expect("timed out");
    writer.abort();
}

/// Credit short of a chunk goes out at once rather than waiting for a
/// chunk's worth, toward every peer.
#[tokio::test]
async fn credit_short_of_a_chunk_is_spent_at_once() {
    let mut peers = unadvertised().to_vec();
    peers.push(("a record with a window", record(Some(100_000))));
    for (what, payload) in peers {
        let (mux, mut peer) = session_against(&payload, MUX, "ws").await;
        let window = Hello::decode(&payload)
            .ok()
            .and_then(|hello| hello.mux_peer().window)
            .unwrap_or(MUX.unadvertised_window_bytes) as usize;
        let check = async {
            let (id, writer) = fills_exactly(&mux, &mut peer, window).await;
            let short = MUX.max_chunk_bytes / 16;
            peer.send(&Frame::Credit { id, bytes: short }.encode())
                .await
                .unwrap();
            assert_eq!(
                data_bytes(&until_quiet(&mut peer).await, id),
                short as usize,
                "{what}"
            );
            writer.abort();
        };
        timeout(BOUND * 3, check)
            .await
            .unwrap_or_else(|_| panic!("{what}: timed out"));
    }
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

/// One read spanning payloads queued ahead of a stream's failure returns
/// them all; the failure comes on the next read.
#[tokio::test]
async fn bytes_ahead_of_a_failure_are_read_before_it() {
    let window = 32 * 1024;
    let cfg = MuxConfig {
        receive_window_bytes: window as u32,
        ..MUX
    };
    let (mux, mut peer) = session_against(&record(Some(1 << 20)), cfg, "ws").await;
    let mut stream = peer_opens(&mux, &mut peer, &[window / 2, window / 2, 1]).await;
    // Frames are dispatched in order, so once this stream is accepted the
    // overrun has been queued behind the two payloads.
    let barrier = Frame::Open {
        id: 4,
        dial: "x".into(),
    };
    peer.send(&barrier.encode()).await.unwrap();
    timeout(BOUND, mux.accept()).await.unwrap().unwrap();

    let mut buf = vec![0; 2 * window];
    let n = timeout(BOUND, stream.read(&mut buf))
        .await
        .expect("read timed out")
        .expect("the bytes ahead of the failure were dropped");
    assert_eq!(n, window);
    let next = timeout(BOUND, stream.read(&mut buf))
        .await
        .expect("read timed out");
    assert!(next.is_err(), "{next:?}");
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

/// A link that carries `RATE` bytes per second each way.
struct Paced(Box<dyn Transport>);
struct PacedSink(Box<dyn TransportSink>);

const RATE: f64 = 4_000_000.0;

fn pace(len: usize) -> Duration {
    Duration::from_secs_f64(len as f64 / RATE)
}

#[async_trait]
impl Transport for Paced {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        tokio::time::sleep(pace(msg.len())).await;
        self.0.send(msg).await
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        self.0.recv().await
    }
    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let (sink, source) = self.0.split();
        (Box::new(PacedSink(sink)), source)
    }
    fn name(&self) -> &'static str {
        "ws"
    }
}

#[async_trait]
impl TransportSink for PacedSink {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        tokio::time::sleep(pace(msg.len())).await;
        self.0.send(msg).await
    }
}

/// Two sessions of this build on the defaults over a paced link.
async fn paced_pair() -> (Arc<Mux>, Arc<Mux>) {
    let a = keys::generate().unwrap();
    let b = keys::generate().unwrap();
    let policy = Arc::new(DialPolicy::parse(&[]).unwrap());
    let cfg = |ours: &[u8], theirs: &[u8]| {
        quiet(SessionConfig::new(
            ours.to_vec(),
            theirs.to_vec(),
            vec![],
            policy.clone(),
            Config::default(),
        ))
    };
    let (ca, cb) = (cfg(&a.private, &b.public), cfg(&b.private, &a.public));
    let (ta, tb) = mem::duplex();
    let (ma, mb) = tokio::join!(
        session::establish(Box::new(Paced(Box::new(ta))), &ca, Role::Initiator),
        session::establish(Box::new(Paced(Box::new(tb))), &cb, Role::Responder),
    );
    (ma.unwrap().mux, mb.unwrap().mux)
}

/// Saturated streams keep the link full, yet a new stream's round trip
/// waits behind a few chunks of theirs, not behind their windows.
#[tokio::test(start_paused = true)]
async fn a_new_stream_is_not_queued_behind_bulk_windows() {
    const BULK: usize = 4;
    let (ours, theirs) = paced_pair().await;
    let server = tokio::spawn(async move {
        while let Some((dial, mut stream)) = theirs.accept().await {
            tokio::spawn(async move {
                if dial == "bulk" {
                    let chunk = vec![7u8; 64 * 1024];
                    while stream.write_all(&chunk).await.is_ok() {}
                } else {
                    let mut byte = [0u8; 1];
                    while stream.read_exact(&mut byte).await.is_ok() {
                        if stream.write_all(&byte).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..BULK {
        let mut stream = ours.open("bulk").await;
        let received = received.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                received.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }
        });
    }

    let saturated = Duration::from_secs(2);
    tokio::time::sleep(saturated).await;
    let moved = received.load(std::sync::atomic::Ordering::Relaxed) as f64;
    // The timer's 1 ms resolution holds a 16 KiB frame for 5 ms, about
    // 80% of `RATE`.
    assert!(
        moved > 0.7 * RATE * saturated.as_secs_f64(),
        "the bulk streams moved only {moved} bytes in {saturated:?}"
    );

    let started = tokio::time::Instant::now();
    let mut probe = ours.open("probe").await;
    probe.write_all(b"x").await.unwrap();
    let mut byte = [0u8; 1];
    timeout(BOUND, probe.read_exact(&mut byte))
        .await
        .expect("the probe's round trip hung")
        .unwrap();
    let waited = started.elapsed();
    let windows = pace(BULK * MuxConfig::DEFAULT.receive_window_bytes as usize);
    assert!(
        waited < windows / 8,
        "a new stream's round trip took {waited:?} behind {BULK} saturated streams \
         ({windows:?} drains their windows)"
    );
    ours.close();
    server.abort();
}
