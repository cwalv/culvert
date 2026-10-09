//! Stream multiplexer (M3): many logical byte streams over one `SecureChannel`,
//! each `Frame::Data` chunk mapping to exactly one Noise message, with
//! credit-based backpressure per stream.
//!
//! **Stream id scheme:** the initiator allocates odd ids (1, 3, 5, ...), the
//! responder allocates even ids (2, 4, 6, ...) for streams it opens locally.
//! This avoids collisions without a negotiation round-trip.
//!
//! **Flow control:** each stream direction starts with the sender's own
//! [`MuxConfig::initial_credit_bytes`] send window at `Open` time (no
//! handshake needed, and the peers' values need not match). A sender consumes credit before putting
//! bytes on the wire (blocking once exhausted) and the receiver replenishes
//! the sender's window by emitting `Credit` frames as it drains bytes to the
//! local consumer.
//!
//! Send, receive and keepalive run **concurrently** over the split
//! [`SecureChannel`]: a writer drains the outgoing frame queue (one `Frame` per
//! Noise message, so concurrent streams never interleave partial writes), a
//! reader dispatches incoming frames, and a pinger feeds `Ping` into the queue.
//! A slow outbound send never stalls inbound processing, so inbound `Credit`
//! keeps unblocking writers (no head-of-line blocking between directions).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{ready, Context as TaskContext, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinHandle;

use crate::config::{ms, MuxConfig};
use crate::proto::{Frame, StreamId};
use crate::secure::{SecureChannel, SecureReader, SecureWriter};

type Inbound = io::Result<Vec<u8>>;

/// Per-stream state visible to the mux's read loop (routing table entry).
struct StreamHandle {
    /// Delivers `Data` payloads (in order) to the local `Stream` reader.
    /// `None` once the peer has sent `Close` (half-close: dropping the sender
    /// surfaces as EOF to the local reader) or the mux has gone down.
    inbound_tx: Option<mpsc::UnboundedSender<Inbound>>,
    /// Remaining send-window for this stream, replenished by inbound `Credit`
    /// frames from the peer. Closed when the mux goes down.
    send_credit: Arc<Semaphore>,
}

impl StreamHandle {
    fn fail(&mut self) {
        if let Some(tx) = self.inbound_tx.take() {
            let _ = tx.send(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tunnel down",
            )));
        }
        self.send_credit.close();
    }
}

/// The routing table. Once `down`, every present and future stream is failed:
/// reads error after draining what already arrived, writes error.
struct Table {
    streams: HashMap<StreamId, StreamHandle>,
    down: watch::Sender<bool>,
    initial_credit: usize,
}

impl Table {
    fn shared(initial_credit: u32) -> SharedTable {
        Arc::new(StdMutex::new(Table {
            streams: HashMap::new(),
            down: watch::Sender::new(false),
            initial_credit: initial_credit as usize,
        }))
    }

    fn register(&mut self, id: StreamId) -> (Arc<Semaphore>, mpsc::UnboundedReceiver<Inbound>) {
        let send_credit = Arc::new(Semaphore::new(self.initial_credit));
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let mut handle = StreamHandle {
            inbound_tx: Some(inbound_tx),
            send_credit: send_credit.clone(),
        };
        if *self.down.borrow() {
            handle.fail();
        }
        self.streams.insert(id, handle);
        (send_credit, inbound_rx)
    }

    fn fail_all(&mut self) {
        self.down.send_replace(true);
        for handle in self.streams.values_mut() {
            handle.fail();
        }
    }
}

type SharedTable = Arc<StdMutex<Table>>;

/// A logical multiplexed byte stream. Implements [`AsyncRead`] + [`AsyncWrite`]
/// so it can be used directly with `tokio::io::copy_bidirectional`.
pub struct Stream {
    id: StreamId,
    write_tx: mpsc::UnboundedSender<Frame>,
    send_credit: Arc<Semaphore>,
    inbound_rx: mpsc::UnboundedReceiver<Inbound>,
    read_buf: Vec<u8>,
    write_fut: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    table: SharedTable,
    max_chunk: usize,
    /// Whether `Close` (our half-close) has been sent; it is sent exactly once.
    write_close_sent: bool,
}

impl Stream {
    fn new(
        id: StreamId,
        write_tx: mpsc::UnboundedSender<Frame>,
        table: SharedTable,
        max_chunk: usize,
    ) -> Self {
        let (send_credit, inbound_rx) = table.lock().unwrap().register(id);
        Stream {
            id,
            write_tx,
            send_credit,
            inbound_rx,
            read_buf: Vec::new(),
            write_fut: None,
            table,
            max_chunk,
            write_close_sent: false,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    fn send_close_frame(&mut self) {
        if !self.write_close_sent {
            let _ = self.write_tx.send(Frame::Close {
                id: self.id,
                error: None,
            });
            self.write_close_sent = true;
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.send_close_frame();
        self.table.lock().unwrap().streams.remove(&self.id);
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.drain(..n);
                // Replenish the peer's send window for what was just delivered.
                if n > 0 {
                    let _ = self.write_tx.send(Frame::Credit {
                        id: self.id,
                        bytes: n as u32,
                    });
                }
                return Poll::Ready(Ok(()));
            }
            match self.inbound_rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => self.read_buf = chunk,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())), // peer closed: EOF
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if let Some(fut) = self.write_fut.as_mut() {
                let res = ready!(fut.as_mut().poll(cx));
                self.write_fut = None;
                return Poll::Ready(res);
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(self.max_chunk);
            let chunk = buf[..n].to_vec();
            let id = self.id;
            let credit = self.send_credit.clone();
            let write_tx = self.write_tx.clone();
            self.write_fut = Some(Box::pin(async move {
                // Blocking here until the peer grants credit IS the backpressure.
                let permit = credit
                    .acquire_many_owned(n as u32)
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tunnel down"))?;
                permit.forget(); // consumed until an explicit Credit frame replenishes it
                write_tx
                    .send(Frame::Data { id, bytes: chunk })
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tunnel down"))?;
                Ok(n)
            }));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // Half-close only: our read direction stays open until the Stream drops.
        self.send_close_frame();
        Poll::Ready(Ok(()))
    }
}

/// Owns a `SecureChannel` and multiplexes many `Stream`s over it.
///
/// The mux goes down when the transport ends, a frame fails to decrypt, the
/// peer falls silent past [`MuxConfig::dead_peer_timeout_ms`], or [`Mux::close`] is called.
/// Going down fails every stream (open or opened later) and ends `accept`.
pub struct Mux {
    write_tx: mpsc::UnboundedSender<Frame>,
    next_id: AtomicU32,
    table: SharedTable,
    accept_rx: AsyncMutex<mpsc::UnboundedReceiver<(String, Stream)>>,
    driver: JoinHandle<()>,
    max_chunk: usize,
}

impl Drop for Mux {
    fn drop(&mut self) {
        self.close();
    }
}

impl Mux {
    /// Spawns the driver over `secure` and returns a handle to open and accept
    /// streams. `is_initiator` picks this side's id parity; a peer that
    /// `peer_pings` is held to [`MuxConfig::dead_peer_timeout_ms`].
    pub fn start(
        secure: SecureChannel,
        is_initiator: bool,
        cfg: MuxConfig,
        peer_pings: bool,
    ) -> Mux {
        let deadline = peer_pings.then_some(ms(cfg.dead_peer_timeout_ms));
        let max_chunk = cfg.max_chunk_bytes as usize;
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let table = Table::shared(cfg.initial_credit_bytes);
        let driver = tokio::spawn(drive(
            secure,
            write_rx,
            write_tx.clone(),
            table.clone(),
            accept_tx,
            ms(cfg.keepalive_interval_ms),
            deadline,
            max_chunk,
        ));
        Mux {
            write_tx,
            next_id: AtomicU32::new(if is_initiator { 1 } else { 2 }),
            table,
            accept_rx: AsyncMutex::new(accept_rx),
            driver,
            max_chunk,
        }
    }

    /// Open a new logical stream; the peer will see `Open{dial}` and (in the
    /// forwarder) dial that endpoint on its side. On a downed mux the stream
    /// is born failed.
    pub async fn open(&self, dial: impl Into<String>) -> Stream {
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let stream = Stream::new(
            id,
            self.write_tx.clone(),
            self.table.clone(),
            self.max_chunk,
        );
        let _ = self.write_tx.send(Frame::Open {
            id,
            dial: dial.into(),
        });
        stream
    }

    /// Wait for the next peer-initiated `Open`, returning its dial spec and a
    /// stream handle to relay to/from the locally dialed endpoint. `None` once
    /// the mux is down.
    pub async fn accept(&self) -> Option<(String, Stream)> {
        self.accept_rx.lock().await.recv().await
    }

    /// Take the mux down now.
    pub fn close(&self) {
        self.driver.abort();
        self.table.lock().unwrap().fail_all();
    }

    pub fn is_down(&self) -> bool {
        *self.table.lock().unwrap().down.borrow()
    }

    /// Resolves once the mux is down. Independent of any stream, so a relay
    /// can drop its local socket even while it is only waiting to read it.
    pub fn closed(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut down = self.table.lock().unwrap().down.subscribe();
        async move {
            let _ = down.wait_for(|down| *down).await;
        }
    }
}

/// Runs the writer, reader and pinger concurrently in one task; whichever
/// ends first takes the mux down.
#[allow(clippy::too_many_arguments)]
async fn drive(
    secure: SecureChannel,
    write_rx: mpsc::UnboundedReceiver<Frame>,
    write_tx: mpsc::UnboundedSender<Frame>,
    table: SharedTable,
    accept_tx: mpsc::UnboundedSender<(String, Stream)>,
    ping_interval: Duration,
    deadline: Option<Duration>,
    max_chunk: usize,
) {
    let (writer, reader) = secure.into_split();
    let why = tokio::select! {
        why = write_loop(writer, write_rx) => why,
        why = read_loop(reader, &table, &accept_tx, &write_tx, deadline, max_chunk) => why,
        why = ping_loop(&write_tx, ping_interval) => why,
    };
    tracing::info!("mux down: {why}");
    table.lock().unwrap().fail_all();
}

/// Drains the outgoing frame queue onto the wire, one `Frame` per Noise
/// message. Being the sole writer, it can never interleave partial frames.
async fn write_loop(
    mut writer: SecureWriter,
    mut write_rx: mpsc::UnboundedReceiver<Frame>,
) -> String {
    while let Some(frame) = write_rx.recv().await {
        if let Err(e) = writer.send(&frame.encode()).await {
            return format!("send failed: {e:#}");
        }
    }
    "frame queue closed".into()
}

async fn ping_loop(write_tx: &mpsc::UnboundedSender<Frame>, interval: Duration) -> String {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if write_tx.send(Frame::Ping).is_err() {
            return "frame queue closed".into();
        }
    }
}

/// Reads incoming frames and dispatches them. Runs concurrently with the
/// writer, so inbound `Credit` frames are processed even while an outbound
/// send is slow. With a `deadline`, every gap between inbound frames, the
/// first counted from the handshake, must stay under it.
async fn read_loop(
    mut reader: SecureReader,
    table: &SharedTable,
    accept_tx: &mpsc::UnboundedSender<(String, Stream)>,
    write_tx: &mpsc::UnboundedSender<Frame>,
    deadline: Option<Duration>,
    max_chunk: usize,
) -> String {
    let mut undecodable_seen = false;
    loop {
        let next = match deadline {
            Some(limit) => match tokio::time::timeout(limit, reader.recv()).await {
                Ok(next) => next,
                Err(_) => return format!("peer silent for {limit:?}"),
            },
            None => reader.recv().await,
        };
        let bytes = match next {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return "transport closed".into(),
            Err(e) => return format!("receive failed: {e:#}"),
        };
        let frame = match Frame::decode(&bytes) {
            Ok(frame) => frame,
            Err(e) => {
                if !undecodable_seen {
                    undecodable_seen = true;
                    tracing::warn!("dropping undecodable frames from the peer: {e:#}");
                }
                continue;
            }
        };
        match frame {
            Frame::Open { id, dial } => {
                if *table.lock().unwrap().down.borrow() {
                    return "closed".into();
                }
                let stream = Stream::new(id, write_tx.clone(), table.clone(), max_chunk);
                if accept_tx.send((dial, stream)).is_err() {
                    return "mux dropped".into();
                }
            }
            Frame::Data { id, bytes } => {
                let tx = table
                    .lock()
                    .unwrap()
                    .streams
                    .get(&id)
                    .and_then(|h| h.inbound_tx.clone());
                if let Some(tx) = tx {
                    let _ = tx.send(Ok(bytes));
                }
                // Unknown/half-closed stream id: peer raced a Close; drop silently.
            }
            Frame::Credit { id, bytes } => {
                let sem = table
                    .lock()
                    .unwrap()
                    .streams
                    .get(&id)
                    .map(|h| h.send_credit.clone());
                if let Some(sem) = sem {
                    sem.add_permits(bytes as usize);
                }
            }
            Frame::Close { id, .. } => {
                // Half-close: only the peer's write direction is done; our
                // write direction (send_credit) stays live.
                if let Some(handle) = table.lock().unwrap().streams.get_mut(&id) {
                    handle.inbound_tx = None;
                }
            }
            Frame::Ping => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use anyhow::anyhow;
    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc as tokio_mpsc;

    use crate::transport::{ChannelSource, Transport, TransportSink, TransportSource};

    /// Drive one side of a full-duplex stream: write `to_send` and concurrently
    /// read `expect_len` bytes back, returning what was read.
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

    async fn mux_pair() -> (Mux, Mux) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = crate::transport::mem::duplex();

        let client_fut =
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]);
        let server_fut =
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]);
        let (c, s) = tokio::join!(client_fut, server_fut);
        let client_chan = c.expect("client handshake");
        let server_chan = s.expect("server handshake");

        (
            Mux::start(client_chan, true, MuxConfig::DEFAULT, true),
            Mux::start(server_chan, false, MuxConfig::DEFAULT, true),
        )
    }

    #[tokio::test]
    async fn stream_delivers_payload_larger_than_initial_credit_intact_and_in_order() {
        let (client_mux, server_mux) = mux_pair().await;

        let mut client_stream = client_mux.open("test-endpoint").await;
        let (dial, mut server_stream) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .expect("accept timed out")
                .expect("accept returned None");
        assert_eq!(dial, "test-endpoint");

        // 3x the initial window, so the writer must block at least twice on
        // credit replenishment for the whole payload to get through.
        let payload: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize * 3))
            .map(|i| (i % 251) as u8)
            .collect();
        let payload_for_writer = payload.clone();

        let writer = tokio::spawn(async move {
            client_stream.write_all(&payload_for_writer).await.unwrap();
            client_stream.flush().await.unwrap();
        });

        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(
            Duration::from_secs(5),
            server_stream.read_exact(&mut received),
        )
        .await
        .expect("read timed out")
        .unwrap();

        assert_eq!(received, payload);
        tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("writer timed out")
            .unwrap();
    }

    #[tokio::test]
    async fn concurrent_streams_do_not_cross_talk() {
        let (client_mux, server_mux) = mux_pair().await;

        let mut s1 = client_mux.open("stream-a").await;
        let mut s2 = client_mux.open("stream-b").await;

        let (d1, mut r1) = tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        let (d2, mut r2) = tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d1, "stream-a");
        assert_eq!(d2, "stream-b");

        let payload_a = vec![0xAAu8; 40_000];
        let payload_b = vec![0xBBu8; 60_000];
        let pa = payload_a.clone();
        let pb = payload_b.clone();

        let w1 = tokio::spawn(async move {
            s1.write_all(&pa).await.unwrap();
            s1.flush().await.unwrap();
        });
        let w2 = tokio::spawn(async move {
            s2.write_all(&pb).await.unwrap();
            s2.flush().await.unwrap();
        });

        let mut got_a = vec![0u8; payload_a.len()];
        let mut got_b = vec![0u8; payload_b.len()];
        tokio::time::timeout(Duration::from_secs(5), r1.read_exact(&mut got_a))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), r2.read_exact(&mut got_b))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(got_a, payload_a);
        assert_eq!(got_b, payload_b);
        tokio::time::timeout(Duration::from_secs(5), w1)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), w2)
            .await
            .unwrap()
            .unwrap();
    }

    /// Full-duplex bulk transfer on a single stream: both sides write a payload
    /// several times the credit window *at the same time* while reading the
    /// other's. Because send and receive are decoupled (Task 2), a writer
    /// blocked on credit never stalls the reader that delivers the inbound
    /// `Credit` frames — so this makes progress and does not deadlock. Under the
    /// old single-task design a slow send could wedge inbound credit here.
    #[tokio::test]
    async fn bidirectional_throughput_does_not_deadlock() {
        let (client_mux, server_mux) = mux_pair().await;

        let client_stream = client_mux.open("duplex").await;
        let (_dial, server_stream) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .unwrap()
                .unwrap();

        let c2s: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize * 3 + 456))
            .map(|i| ((i * 7) % 251) as u8)
            .collect();

        let s2c_len = s2c.len();
        let c2s_len = c2s.len();
        let c2s_expected = c2s.clone();
        let s2c_expected = s2c.clone();

        let client = tokio::spawn(duplex(client_stream, c2s, s2c_len));
        let server = tokio::spawn(duplex(server_stream, s2c, c2s_len));

        let got_on_client = tokio::time::timeout(Duration::from_secs(10), client)
            .await
            .expect("client side deadlocked")
            .unwrap();
        let got_on_server = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server side deadlocked")
            .unwrap();

        assert_eq!(got_on_client, s2c_expected, "server->client stream intact");
        assert_eq!(got_on_server, c2s_expected, "client->server stream intact");
    }

    /// A transport that sleeps before each `send`, over a small channel — so an
    /// outbound send genuinely cannot complete before the peer's next inbound
    /// message (a `Credit` frame) would need to be processed. On localhost the
    /// old single-`select!` mux looked fine because sends completed instantly;
    /// on the real high-latency path (cell egress-proxy ↔ nginx ↔ chost) a
    /// full-duplex transfer crossing the credit window deadlocked, because the
    /// task blocked in `secure.send().await` could not process the credit that
    /// would replenish its own window. This models that latency deterministically.
    struct LatencyTransport {
        tx: tokio_mpsc::Sender<Vec<u8>>,
        rx: tokio_mpsc::Receiver<Vec<u8>>,
        delay: Duration,
    }

    struct LatencySink {
        tx: tokio_mpsc::Sender<Vec<u8>>,
        delay: Duration,
    }

    fn duplex_with_latency(cap: usize, delay: Duration) -> (LatencyTransport, LatencyTransport) {
        let (tx_a, rx_b) = tokio_mpsc::channel(cap);
        let (tx_b, rx_a) = tokio_mpsc::channel(cap);
        (
            LatencyTransport {
                tx: tx_a,
                rx: rx_a,
                delay,
            },
            LatencyTransport {
                tx: tx_b,
                rx: rx_b,
                delay,
            },
        )
    }

    #[async_trait]
    impl Transport for LatencyTransport {
        async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
            tokio::time::sleep(self.delay).await;
            self.tx.send(msg).await.map_err(|_| anyhow!("peer dropped"))
        }
        async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(self.rx.recv().await)
        }
        fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
            let LatencyTransport { tx, rx, delay } = *self;
            (
                Box::new(LatencySink { tx, delay }),
                Box::new(ChannelSource::new(rx, None)),
            )
        }
        fn name(&self) -> &'static str {
            "mem"
        }
    }

    #[async_trait]
    impl TransportSink for LatencySink {
        async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
            tokio::time::sleep(self.delay).await;
            self.tx.send(msg).await.map_err(|_| anyhow!("peer dropped"))
        }
    }

    async fn mux_pair_latency(cap: usize, delay: Duration) -> (Mux, Mux) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = duplex_with_latency(cap, delay);

        let client_fut =
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]);
        let server_fut =
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]);
        let (c, s) = tokio::join!(client_fut, server_fut);
        (
            Mux::start(c.expect("client handshake"), true, MuxConfig::DEFAULT, true),
            Mux::start(
                s.expect("server handshake"),
                false,
                MuxConfig::DEFAULT,
                true,
            ),
        )
    }

    /// Regression for the real-path head-of-line deadlock: a full-duplex echo
    /// pushing more than the initial credit each way over a *latency-injected*
    /// transport must still complete. Under the old coupled send+recv loop this
    /// wedged just past the credit window (reproduced live at ~286 KB on a
    /// 300 KB transfer); the decoupled writer/reader keeps processing inbound
    /// credit while a send is in flight, so it makes progress. Verified to
    /// deadlock (20s timeout) on the old single-`select!` loop.
    #[tokio::test]
    async fn duplex_over_credit_window_survives_transport_latency() {
        // Small channel + per-send delay: a send cannot drain before the peer's
        // credit must be handled — exactly the condition that wedged the wire.
        let (client_mux, server_mux) = mux_pair_latency(4, Duration::from_millis(2)).await;

        let client_stream = client_mux.open("duplex").await;
        let (_dial, server_stream) =
            tokio::time::timeout(Duration::from_secs(10), server_mux.accept())
                .await
                .unwrap()
                .unwrap();

        // Both payloads cross the initial credit, so both directions must have their
        // window replenished mid-transfer (the step that deadlocked).
        let c2s: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize + 40_000))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c: Vec<u8> = (0..(MuxConfig::DEFAULT.initial_credit_bytes as usize + 50_000))
            .map(|i| ((i * 3) % 251) as u8)
            .collect();
        let c2s_expected = c2s.clone();
        let s2c_expected = s2c.clone();
        let c2s_len = c2s.len();
        let s2c_len = s2c.len();

        let client = tokio::spawn(duplex(client_stream, c2s, s2c_len));
        let server = tokio::spawn(duplex(server_stream, s2c, c2s_len));

        let got_on_client = tokio::time::timeout(Duration::from_secs(20), client)
            .await
            .expect("client side deadlocked past the credit window")
            .unwrap();
        let got_on_server = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("server side deadlocked past the credit window")
            .unwrap();

        assert_eq!(got_on_client, s2c_expected, "server->client stream intact");
        assert_eq!(got_on_server, c2s_expected, "client->server stream intact");
    }

    const FAST: MuxConfig = MuxConfig {
        keepalive_interval_ms: 100,
        dead_peer_timeout_ms: 500,
        ..MuxConfig::DEFAULT
    };

    /// A client mux over `keepalive`, plus the server's raw secure channel so
    /// a test can play a peer that misbehaves at the frame level. The mux
    /// holds the peer to the dead-peer deadline if it `pings`.
    async fn mux_and_raw_peer(cfg: MuxConfig, pings: bool) -> (Mux, SecureChannel) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = crate::transport::mem::duplex();
        let (c, s) = tokio::join!(
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]),
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]),
        );
        (Mux::start(c.unwrap(), true, cfg, pings), s.unwrap())
    }

    async fn expect_failed(stream: &mut Stream) {
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("read on a downed mux must not hang");
        assert!(
            read.is_err(),
            "read on a downed mux must error, got {read:?}"
        );
        let write = tokio::time::timeout(Duration::from_secs(5), stream.write_all(b"late"))
            .await
            .expect("write on a downed mux must not hang");
        assert!(write.is_err(), "write on a downed mux must error");
    }

    #[tokio::test]
    async fn transport_end_fails_every_stream_on_both_sides() {
        let (client_mux, server_mux) = mux_pair().await;
        let mut client_stream = client_mux.open("idle").await;
        let (_dial, mut server_stream) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .unwrap()
                .unwrap();

        server_mux.close();

        tokio::time::timeout(Duration::from_secs(5), client_mux.closed())
            .await
            .expect("closed() must resolve once the mux is down");
        expect_failed(&mut server_stream).await;
        expect_failed(&mut client_stream).await;
        expect_failed(&mut client_mux.open("after").await).await;
        let accept = tokio::time::timeout(Duration::from_secs(5), client_mux.accept()).await;
        assert!(
            matches!(accept, Ok(None)),
            "accept must end on a downed mux"
        );
    }

    #[tokio::test]
    async fn frozen_peer_is_declared_dead_without_ever_pinging() {
        let (mux, peer) = mux_and_raw_peer(FAST, true).await;
        let mut stream = mux.open("idle").await;
        // The peer neither reads nor sends, but keeps the link open.
        let started = tokio::time::Instant::now();
        expect_failed(&mut stream).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(mux.is_down());
        drop(peer);
    }

    /// A peer that does not announce pings moves real traffic, never pings,
    /// and idles past the timeout: it stays up.
    #[tokio::test]
    async fn peer_without_hello_is_not_timed_out() {
        let (mux, peer) = mux_and_raw_peer(FAST, false).await;
        let (mut sink, mut source) = peer.into_split();
        let echo = tokio::spawn(async move {
            while let Ok(Some(bytes)) = source.recv().await {
                if let Ok(Frame::Data { id, bytes }) = Frame::decode(&bytes) {
                    let credit = Frame::Credit {
                        id,
                        bytes: bytes.len() as u32,
                    };
                    sink.send(&credit.encode()).await.unwrap();
                    sink.send(&Frame::Data { id, bytes }.encode())
                        .await
                        .unwrap();
                }
            }
        });

        let mut stream = mux.open("echo").await;
        let mut got = [0u8; 6];
        stream.write_all(b"before").await.unwrap();
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"before");

        tokio::time::sleep(ms(FAST.dead_peer_timeout_ms) * 4).await;
        assert!(
            !mux.is_down(),
            "a peer without liveness must not be timed out"
        );
        stream.write_all(b"after!").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("echo after idling")
            .unwrap();
        assert_eq!(&got, b"after!");
        echo.abort();
    }
}
