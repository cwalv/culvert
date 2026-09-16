//! Stream multiplexer (M3): many logical byte streams over one `SecureChannel`,
//! each `Frame::Data` chunk mapping to exactly one Noise message, with
//! credit-based backpressure per stream.
//!
//! **Stream id scheme:** the initiator allocates odd ids (1, 3, 5, ...), the
//! responder allocates even ids (2, 4, 6, ...) for streams it opens locally.
//! This avoids collisions without a negotiation round-trip.
//!
//! **Flow control:** each stream direction starts with an implicit
//! [`INITIAL_CREDIT`]-byte send window that both peers assume is granted at
//! `Open` time (no handshake needed). A sender consumes credit before putting
//! bytes on the wire (blocking once exhausted) and the receiver replenishes
//! the sender's window by emitting `Credit` frames as it drains bytes to the
//! local consumer.
//!
//! Send and receive run in **two independent tasks** over the split
//! [`SecureChannel`]: a writer drains the outgoing frame queue (one `Frame` per
//! Noise message, so concurrent streams never interleave partial writes) and a
//! reader dispatches incoming frames. Decoupling them means a slow outbound
//! send (a blocked upstream POST) never stalls inbound processing — crucially,
//! inbound `Credit` frames keep flowing to unblock writers, so there is no
//! head-of-line blocking between the two directions.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{ready, Context as TaskContext, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinHandle;

use crate::proto::{Frame, StreamId, INITIAL_CREDIT, MAX_CHUNK};
use crate::secure::{SecureChannel, SecureReader, SecureWriter};

/// Per-stream state visible to the mux's read loop (routing table entry).
struct StreamHandle {
    /// Delivers `Data` payloads (in order) to the local `Stream` reader.
    /// `None` once the peer has sent `Close` (half-close: its write side is
    /// done, so no more `Data` will arrive for this id) — dropping the old
    /// sender is what surfaces as EOF to the local reader. `send_credit`
    /// stays live so a still-open local write direction keeps working.
    inbound_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Remaining send-window for this stream, replenished by inbound `Credit`
    /// frames from the peer.
    send_credit: Arc<Semaphore>,
}

/// A logical multiplexed byte stream. Implements [`AsyncRead`] + [`AsyncWrite`]
/// so it can be used directly with `tokio::io::copy_bidirectional`.
pub struct Stream {
    id: StreamId,
    write_tx: mpsc::UnboundedSender<Frame>,
    send_credit: Arc<Semaphore>,
    inbound_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    read_buf: Vec<u8>,
    write_fut: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    streams: Arc<StdMutex<HashMap<StreamId, StreamHandle>>>,
    /// Whether we've told the peer our write direction is done (half-close).
    /// Set by `poll_shutdown` and (if not already set) by `Drop`; guards
    /// against sending `Close` twice.
    write_close_sent: bool,
}

impl Stream {
    fn new(
        id: StreamId,
        write_tx: mpsc::UnboundedSender<Frame>,
        send_credit: Arc<Semaphore>,
        inbound_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        streams: Arc<StdMutex<HashMap<StreamId, StreamHandle>>>,
    ) -> Self {
        Stream {
            id,
            write_tx,
            send_credit,
            inbound_rx,
            read_buf: Vec::new(),
            write_fut: None,
            streams,
            write_close_sent: false,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Tell the peer our write direction is done (half-close), exactly once.
    /// Does NOT touch local routing — we may still be reading.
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
        // The Stream itself is going away: we're done both reading and
        // writing, so this is the point a half-close (if any) graduates to a
        // full local teardown of the routing table entry.
        self.send_close_frame();
        self.streams.lock().unwrap().remove(&self.id);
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
                // Replenish the peer's send window for what we just delivered
                // to the local consumer.
                if n > 0 {
                    let _ = self.write_tx.send(Frame::Credit {
                        id: self.id,
                        bytes: n as u32,
                    });
                }
                return Poll::Ready(Ok(()));
            }
            match self.inbound_rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => self.read_buf = chunk,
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
            let n = buf.len().min(MAX_CHUNK);
            let chunk = buf[..n].to_vec();
            let id = self.id;
            let credit = self.send_credit.clone();
            let write_tx = self.write_tx.clone();
            self.write_fut = Some(Box::pin(async move {
                // Blocks here until the peer has granted enough credit —
                // this IS the backpressure.
                let permit = credit.acquire_many_owned(n as u32).await.map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "mux stream credit closed")
                })?;
                permit.forget(); // consumed until an explicit Credit frame replenishes it
                write_tx
                    .send(Frame::Data { id, bytes: chunk })
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"))?;
                Ok(n)
            }));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // Half-close: tell the peer we're done writing. Local routing (and
        // our own read direction) stays intact until the Stream is dropped.
        self.send_close_frame();
        Poll::Ready(Ok(()))
    }
}

/// Owns a `SecureChannel` and multiplexes many `Stream`s over it.
pub struct Mux {
    write_tx: mpsc::UnboundedSender<Frame>,
    next_id: AtomicU32,
    streams: Arc<StdMutex<HashMap<StreamId, StreamHandle>>>,
    accept_rx: AsyncMutex<mpsc::UnboundedReceiver<(String, Stream)>>,
    writer_task: JoinHandle<()>,
    reader_task: JoinHandle<()>,
}

impl Drop for Mux {
    fn drop(&mut self) {
        self.writer_task.abort();
        self.reader_task.abort();
    }
}

impl Mux {
    /// Spawns the writer and reader tasks over `secure` and returns a handle to
    /// open and accept streams. `is_initiator` picks this side's id parity.
    pub fn start(secure: SecureChannel, is_initiator: bool) -> Mux {
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let streams: Arc<StdMutex<HashMap<StreamId, StreamHandle>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let (writer, reader) = secure.into_split();
        let writer_task = tokio::spawn(writer_loop(writer, write_rx));
        let reader_task = tokio::spawn(reader_loop(
            reader,
            streams.clone(),
            accept_tx,
            write_tx.clone(),
        ));

        Mux {
            write_tx,
            next_id: AtomicU32::new(if is_initiator { 1 } else { 2 }),
            streams,
            accept_rx: AsyncMutex::new(accept_rx),
            writer_task,
            reader_task,
        }
    }

    /// Open a new logical stream; the peer will see `Open{dial}` and (in the
    /// forwarder) dial that endpoint on its side.
    pub async fn open(&self, dial: impl Into<String>) -> Stream {
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let send_credit = Arc::new(Semaphore::new(INITIAL_CREDIT as usize));
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        self.streams.lock().unwrap().insert(
            id,
            StreamHandle {
                inbound_tx: Some(inbound_tx),
                send_credit: send_credit.clone(),
            },
        );
        let stream = Stream::new(
            id,
            self.write_tx.clone(),
            send_credit,
            inbound_rx,
            self.streams.clone(),
        );
        // Best-effort: if the mux loop already died the stream will simply
        // observe a closed channel on first read/write.
        let _ = self.write_tx.send(Frame::Open {
            id,
            dial: dial.into(),
        });
        stream
    }

    /// Wait for the next peer-initiated `Open`, returning its dial spec and a
    /// stream handle to relay to/from the locally dialed endpoint.
    pub async fn accept(&self) -> Option<(String, Stream)> {
        self.accept_rx.lock().await.recv().await
    }
}

/// Drains the outgoing frame queue onto the wire, one `Frame` per Noise
/// message. Being the sole writer, it can never interleave partial frames.
async fn writer_loop(mut writer: SecureWriter, mut write_rx: mpsc::UnboundedReceiver<Frame>) {
    while let Some(frame) = write_rx.recv().await {
        if writer.send(&frame.encode()).await.is_err() {
            break; // transport gone
        }
    }
    // All senders dropped (Mux + every Stream gone) or the transport died.
}

/// Reads incoming frames and dispatches them. Runs concurrently with the writer,
/// so inbound `Credit` frames are processed even while an outbound send is slow.
async fn reader_loop(
    mut reader: SecureReader,
    streams: Arc<StdMutex<HashMap<StreamId, StreamHandle>>>,
    accept_tx: mpsc::UnboundedSender<(String, Stream)>,
    write_tx: mpsc::UnboundedSender<Frame>,
) {
    loop {
        let bytes = match reader.recv().await {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(_) => break,
        };
        let Ok(frame) = Frame::decode(&bytes) else {
            continue; // drop malformed frames rather than tear down the mux
        };
        match frame {
            Frame::Open { id, dial } => {
                let send_credit = Arc::new(Semaphore::new(INITIAL_CREDIT as usize));
                let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
                streams.lock().unwrap().insert(
                    id,
                    StreamHandle {
                        inbound_tx: Some(inbound_tx),
                        send_credit: send_credit.clone(),
                    },
                );
                let stream = Stream::new(
                    id,
                    write_tx.clone(),
                    send_credit,
                    inbound_rx,
                    streams.clone(),
                );
                if accept_tx.send((dial, stream)).is_err() {
                    break; // owner dropped the mux; stop pumping
                }
            }
            Frame::Data { id, bytes } => {
                let tx = streams
                    .lock()
                    .unwrap()
                    .get(&id)
                    .and_then(|h| h.inbound_tx.clone());
                if let Some(tx) = tx {
                    let _ = tx.send(bytes);
                }
                // Unknown/half-closed stream id: peer raced a Close; drop silently.
            }
            Frame::Credit { id, bytes } => {
                let sem = streams
                    .lock()
                    .unwrap()
                    .get(&id)
                    .map(|h| h.send_credit.clone());
                if let Some(sem) = sem {
                    sem.add_permits(bytes as usize);
                }
            }
            Frame::Close { id, .. } => {
                // Half-close: the peer's write direction for this stream is
                // done. Drop (only) the inbound sender so the local reader
                // sees EOF once it drains what's already queued; leave the
                // routing entry (and send_credit) alive in case we're still
                // writing to them.
                if let Some(handle) = streams.lock().unwrap().get_mut(&id) {
                    handle.inbound_tx = None;
                }
            }
            Frame::Ping => {
                // Liveness only; the HTTP transport already keeps the
                // connection alive below this layer.
            }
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

        let client_fut = SecureChannel::initiator(Box::new(a), &client.private, &server.public);
        let server_fut = SecureChannel::responder(Box::new(b), &server.private, &client.public);
        let (c, s) = tokio::join!(client_fut, server_fut);
        let client_chan = c.expect("client handshake");
        let server_chan = s.expect("server handshake");

        (
            Mux::start(client_chan, true),
            Mux::start(server_chan, false),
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
        let payload: Vec<u8> = (0..(INITIAL_CREDIT as usize * 3))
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

        let c2s: Vec<u8> = (0..(INITIAL_CREDIT as usize * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c: Vec<u8> = (0..(INITIAL_CREDIT as usize * 3 + 456))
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

        let client_fut = SecureChannel::initiator(Box::new(a), &client.private, &server.public);
        let server_fut = SecureChannel::responder(Box::new(b), &server.private, &client.public);
        let (c, s) = tokio::join!(client_fut, server_fut);
        (
            Mux::start(c.expect("client handshake"), true),
            Mux::start(s.expect("server handshake"), false),
        )
    }

    /// Regression for the real-path head-of-line deadlock: a full-duplex echo
    /// pushing more than `INITIAL_CREDIT` each way over a *latency-injected*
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

        // Both payloads cross INITIAL_CREDIT, so both directions must have their
        // window replenished mid-transfer (the step that deadlocked).
        let c2s: Vec<u8> = (0..(INITIAL_CREDIT as usize + 40_000))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c: Vec<u8> = (0..(INITIAL_CREDIT as usize + 50_000))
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
}
