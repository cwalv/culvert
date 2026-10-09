//! Parallel downloads over one sse session, on the real `/poll` + `/push`
//! path: the client's credit and acks keep reaching a server whose down
//! stream is saturated, and the link is never redialed for it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use culvert::config::Config;
use culvert::keys;
use culvert::mux::{Mux, Peer};
use culvert::secure::SecureChannel;
use culvert::transport::http::{transport_router, HttpClientTransport, HttpDialer};
use culvert::transport::reliable::{Dialer, LinkSink, LinkSource, ServerTransport};

const STREAMS: usize = 16;
const BYTES: usize = 1 << 20;
const BOUND: Duration = Duration::from_secs(60);

/// Counts the links the client pump opens.
struct Counting {
    inner: HttpDialer,
    dials: Arc<AtomicUsize>,
}

#[async_trait]
impl Dialer for Counting {
    async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        self.inner.dial(ack).await
    }
}

fn body() -> Arc<Vec<u8>> {
    Arc::new((0..BYTES).map(|i| (i % 251) as u8).collect())
}

/// The bench's failing cell, in process: 16 parallel downloads over sse with
/// a 2 MiB window fill the server's inbound queue, and a refused `/push` must
/// be posted again on the same link: redialing replays both resend buffers
/// from their oldest segment, which under this load repeats until both ends
/// declare the other silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_downloads_over_sse_never_redial() {
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = dials.clone();
    tokio::time::timeout(BOUND, downloads(counted))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{STREAMS} parallel downloads missed {BOUND:?}; the link was dialed {} times",
                dials.load(Ordering::Relaxed)
            )
        });
    assert_eq!(dials.load(Ordering::Relaxed), 1, "the link was redialed");
}

/// Sets up the session, counting dials in `dials`, and runs the downloads.
async fn downloads(dials: Arc<AtomicUsize>) {
    let mut cfg = Config::default();
    cfg.transport.sse.receive_window_bytes = 2 << 20;
    // A short inbound queue makes the server refuse some `/push`es for sure.
    cfg.reliable.channel_capacity = 4;
    let mux_cfg = cfg.mux_for("sse");
    let server_kp = keys::generate().unwrap();
    let client_kp = keys::generate().unwrap();

    let (server_priv, client_pub) = (server_kp.private.clone(), client_kp.public.clone());
    let file = body();
    let served = file.clone();
    let router = transport_router(&cfg, move |t: ServerTransport| {
        let (server_priv, client_pub) = (server_priv.clone(), client_pub.clone());
        let served = served.clone();
        async move {
            let chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                .await
                .expect("responder handshake");
            let mux = Arc::new(Mux::start(chan, false, mux_cfg, Peer::like(&mux_cfg)));
            while let Some((_dial, mut stream)) = mux.accept().await {
                let served = served.clone();
                tokio::spawn(async move {
                    let _ = stream.write_all(&served).await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let dialer = Counting {
        inner: HttpDialer::new(&format!("http://{addr}"), &cfg).unwrap(),
        dials,
    };
    let t = HttpClientTransport::over_dialer(Arc::new(dialer), &cfg)
        .await
        .unwrap();
    let chan = SecureChannel::initiator(Box::new(t), &client_kp.private, &server_kp.public, &[])
        .await
        .expect("initiator handshake");
    let mux = Arc::new(Mux::start(chan, true, mux_cfg, Peer::like(&mux_cfg)));

    let downloads = (0..STREAMS).map(|n| {
        let mux = mux.clone();
        tokio::spawn(async move {
            let mut stream = mux.open(format!("file-{n}")).await;
            let mut got = Vec::with_capacity(BYTES);
            stream.read_to_end(&mut got).await.map(|_| got)
        })
    });
    let done = futures::future::join_all(downloads).await;
    for (n, got) in done.into_iter().enumerate() {
        let got = got.unwrap().unwrap_or_else(|e| panic!("stream {n}: {e:#}"));
        assert_eq!(got.len(), BYTES, "stream {n}");
        assert!(got == *file, "stream {n} corrupt");
    }
    server.abort();
}
