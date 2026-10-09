//! WebSocket transport: a genuine full-duplex `Transport` impl, alongside
//! `http` (SSE/POST) and `mem`. `culvert connect` prefers this transport when
//! it can be established (see `connect.rs`'s `--transport auto` negotiation);
//! the SSE/POST transport remains as a fallback for a proxy that refuses to
//! `CONNECT` a WebSocket upgrade through.
//!
//! Unlike `http`, this transport carries no reliability layer of its own: a
//! WebSocket connection is itself an ordered, reliable, full-duplex TCP-backed
//! stream for its lifetime, so `Noise`/`Mux` sit directly on top (like `mem`).
//! A dropped WebSocket ends the session outright — `culvert connect` does not
//! resume one, it falls back to the SSE/POST transport (or the caller retries
//! `connect` from scratch).
//!
//! **Client** (`WsClientTransport`): connects `wss://` (or plain `ws://`, used
//! by the direct-connection tests) at `<base>/ws`, either directly or by
//! tunneling through an HTTP forward proxy via `CONNECT` when
//! `https_proxy`/`http_proxy` is set — mirroring
//! `HttpClientTransport::build_client`'s proxy + cell CA bundle handling. One
//! inbound/outbound binary WS frame maps to exactly one transport message.
//! Liveness is the mux's `Ping`; the client's WS `Ping` additionally draws a
//! `Pong` from any server, so the down direction carries traffic even from a
//! server that sends no mux `Ping`.
//!
//! On either side the socket lives at most `transport.ws.close_grace_ms` past
//! the transport handle: long enough to flush what was queued and send a Close, never long
//! enough for a silent or frozen peer to hold it open.
//!
//! **Server** (`ws_router`): an axum `GET /ws` route; each accepted connection
//! is upgraded and handed to the session handler as a fresh
//! `WsServerTransport`, run alongside `transport_router`'s `/poll`+`/push`
//! routes so the server supports both transports simultaneously.

use std::env;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::extract::ws::{Message as AxumMessage, WebSocket, WebSocketUpgrade};
use axum::http::{Extensions, HeaderMap};
use axum::routing::get;
use axum::Router;
use futures::stream::SplitSink;
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_with_config, WebSocketStream};
use url::Url;

use super::{ChannelSink, ChannelSource, Owner, Transport, TransportSink, TransportSource};
use crate::config::{ms, Config, TransportConfig, WsConfig};

/// Runs a socket's writer and reader until both finish, or until
/// `close_grace` after `released` fires, then drops the socket and
/// `_flushed`. Both finish once the peer has answered the writer's Close,
/// so every byte written before it was read: a socket closed with unread
/// input would be reset, losing what it had not sent yet.
async fn run_socket(
    writing: impl Future<Output = ()>,
    reading: impl Future<Output = ()>,
    released: oneshot::Receiver<()>,
    close_grace: Duration,
    _flushed: oneshot::Sender<()>,
) {
    let cutoff = async {
        let _ = released.await;
        tokio::time::sleep(close_grace).await;
    };
    tokio::select! {
        _ = async { tokio::join!(writing, reading) } => {}
        () = cutoff => {}
    }
}

/// Forwards inbound binary frames upward until the socket ends. Once the
/// transport handle is gone it reads on and discards until the peer closes,
/// so the socket is not closed with unread input, which would reset it.
/// Other frame types are not transport messages.
async fn read_frames<S, M, E>(
    mut read: S,
    deliver_tx: mpsc::Sender<Vec<u8>>,
    binary: impl Fn(M) -> Option<Vec<u8>>,
) where
    S: futures::Stream<Item = Result<M, E>> + Unpin,
{
    loop {
        let msg = tokio::select! {
            msg = read.next() => msg,
            () = deliver_tx.closed() => break,
        };
        match msg {
            Some(Ok(msg)) => {
                if let Some(bytes) = binary(msg) {
                    if deliver_tx.send(bytes).await.is_err() {
                        break;
                    }
                }
            }
            Some(Err(_)) | None => return,
        }
    }
    while let Some(Ok(_)) = read.next().await {}
}

/// A type-erased async byte stream: either a bare TCP socket (`ws://`, tests
/// only) or a TLS stream over one (`wss://`, direct or proxied).
trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Full-duplex client transport over a single WebSocket connection.
pub struct WsClientTransport {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    deliver_rx: mpsc::Receiver<Vec<u8>>,
    owner: Owner,
    url: String,
    flushed: oneshot::Receiver<()>,
}

impl WsClientTransport {
    /// Connect to `<base_url>/ws`, swapping the scheme to `ws`/`wss`. Honors
    /// `https_proxy`/`http_proxy` via an HTTP `CONNECT` tunnel and the cell CA
    /// bundle (`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/`REQUESTS_CA_BUNDLE`) for the
    /// TLS leg. The whole setup is bounded by `transport.setup_timeout_ms`.
    pub async fn connect(base_url: &str, cfg: &Config) -> Result<Self> {
        let limit = ms(cfg.transport.setup_timeout_ms);
        let ws_url = ws_url(base_url)?;
        let setup = async {
            let stream = dial_stream(&ws_url, &cfg.transport).await?;
            let limits = message_limits(cfg.transport.max_message_bytes);
            let (ws, _response) = client_async_with_config(ws_url.as_str(), stream, Some(limits))
                .await
                .context("websocket handshake")?;
            anyhow::Ok(ws)
        };
        let ws = tokio::time::timeout(limit, setup)
            .await
            .map_err(|_| anyhow!("ws setup timed out after {limit:?}"))??;
        Ok(Self::from_stream(ws, &cfg.transport.ws, base_url))
    }

    fn from_stream<S>(ws: WebSocketStream<S>, cfg: &WsConfig, url: &str) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (write, read) = ws.split();
        let cap = cfg.channel_capacity as usize;
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (deliver_tx, deliver_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (owner, released) = oneshot::channel::<()>();
        let (flushed_tx, flushed) = oneshot::channel();
        let reading = read_frames(read, deliver_tx, |msg| match msg {
            Message::Binary(bytes) => Some(bytes.to_vec()),
            _ => None,
        });
        tokio::spawn(run_socket(
            client_writer(write, outbound_rx, ms(cfg.ping_interval_ms)),
            reading,
            released,
            ms(cfg.close_grace_ms),
            flushed_tx,
        ));
        WsClientTransport {
            outbound_tx,
            deliver_rx,
            owner: Arc::new(owner),
            url: url.to_string(),
            flushed,
        }
    }
}

#[async_trait]
impl Transport for WsClientTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.outbound_tx
            .send(msg)
            .await
            .map_err(|_| anyhow!("ws client pump stopped"))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.deliver_rx.recv().await)
    }

    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let WsClientTransport {
            outbound_tx,
            deliver_rx,
            owner,
            url: _,
            flushed,
        } = *self;
        (
            Box::new(ChannelSink::new(outbound_tx, Some(owner.clone())).flushed(flushed)),
            Box::new(ChannelSource::new(deliver_rx, Some(owner))),
        )
    }
    fn name(&self) -> &'static str {
        "ws"
    }

    fn remote(&self) -> Option<&str> {
        Some(&self.url)
    }
}

/// Drains outbound app messages onto the wire as binary frames, and injects a
/// keepalive `Ping` on a timer so the link stays busy under the egress
/// proxy's silence cutoff even while the mux above is otherwise idle.
async fn client_writer<S>(
    mut write: SplitSink<WebSocketStream<S>, Message>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    ping_interval: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ping = tokio::time::interval(ping_interval);
    ping.tick().await; // first tick fires immediately; skip it
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if write.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return;
                }
            }
            outbound = outbound_rx.recv() => {
                match outbound {
                    None => {
                        let _ = write.close().await; // transport handle dropped
                        return;
                    }
                    Some(payload) => {
                        if write.send(Message::Binary(payload.into())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    }
}

/// A peer message or frame larger than `max_bytes` fails the socket.
fn message_limits(max_bytes: u32) -> WebSocketConfig {
    let max = Some(max_bytes as usize);
    WebSocketConfig::default()
        .max_message_size(max)
        .max_frame_size(max)
}

/// Rewrite `base_url`'s scheme (`http`/`https` -> `ws`/`wss`) and append
/// `/ws` to its path.
fn ws_url(base_url: &str) -> Result<Url> {
    let mut url = Url::parse(base_url).with_context(|| format!("parse url: {base_url}"))?;
    let scheme = match url.scheme() {
        "https" => "wss",
        "http" => "ws",
        other => bail!("unsupported scheme for websocket transport: {other}"),
    };
    url.set_scheme(scheme)
        .map_err(|_| anyhow!("set websocket scheme"))?;
    let base_path = url.path().trim_end_matches('/');
    url.set_path(&format!("{base_path}/ws"));
    Ok(url)
}

/// Establish the raw stream `ws_url` will run its handshake over: a plain TCP
/// socket for `ws://`, or a TLS stream (direct or through an HTTP `CONNECT`
/// proxy) for `wss://`.
async fn dial_stream(ws_url: &Url, cfg: &TransportConfig) -> Result<Box<dyn AsyncStream>> {
    let tls = ws_url.scheme() == "wss";
    let host = ws_url
        .host_str()
        .ok_or_else(|| anyhow!("websocket url missing host"))?
        .to_string();
    let port = ws_url
        .port_or_known_default()
        .unwrap_or(if tls { 443 } else { 80 });

    let proxy_var = if tls { "https_proxy" } else { "http_proxy" };
    let proxy = env::var(proxy_var)
        .or_else(|_| env::var(proxy_var.to_uppercase()))
        .ok()
        .filter(|s| !s.is_empty());

    let tcp = match proxy {
        Some(proxy_url) => {
            let max_header = cfg.ws.proxy_connect_max_header_bytes as usize;
            connect_via_proxy(&proxy_url, &host, port, max_header).await?
        }
        None => TcpStream::connect((host.as_str(), port))
            .await
            .with_context(|| format!("TCP connect {host}:{port}"))?,
    };
    tcp.set_nodelay(cfg.tcp_nodelay)
        .context("set TCP_NODELAY")?;

    if !tls {
        return Ok(Box::new(tcp));
    }

    let connector = tls_connector()?;
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| anyhow!("invalid TLS server name: {host}"))?
        .to_owned();
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .with_context(|| format!("TLS handshake with {host}"))?;
    Ok(Box::new(tls_stream))
}

/// TCP-connect to the proxy and open a tunnel to `host:port` via `CONNECT`,
/// returning the raw (still unencrypted) stream on success. The caller layers
/// TLS to the real target over this stream, so the proxy — which MITM-
/// terminates TLS on the outer leg — never sees inside it.
async fn connect_via_proxy(
    proxy_url: &str,
    host: &str,
    port: u16,
    max_header: usize,
) -> Result<TcpStream> {
    let proxy = Url::parse(proxy_url).with_context(|| format!("parse proxy url: {proxy_url}"))?;
    let proxy_host = proxy
        .host_str()
        .ok_or_else(|| anyhow!("proxy url missing host"))?;
    let proxy_port = proxy.port_or_known_default().unwrap_or(80);

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .with_context(|| format!("TCP connect to proxy {proxy_host}:{proxy_port}"))?;

    let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .context("send CONNECT")?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .context("read CONNECT response")?;
        if n == 0 {
            bail!("proxy closed the connection during CONNECT");
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > max_header {
            bail!("CONNECT response headers too large");
        }
    }
    let status_line = buf.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let status_line = String::from_utf8_lossy(status_line);
    if !status_line.contains("200") {
        bail!(
            "proxy CONNECT to {host}:{port} failed: {}",
            status_line.trim()
        );
    }
    Ok(stream)
}

/// Build a rustls connector rooted at the bundled webpki roots, plus any extra
/// certs from the cell CA bundle — mirrors
/// `HttpClientTransport::build_client`'s cert handling.
fn tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"] {
        if let Ok(path) = env::var(var) {
            if let Ok(pem) = std::fs::read(&path) {
                for cert in rustls_pemfile::certs(&mut pem.as_slice()).flatten() {
                    let _ = roots.add(cert);
                }
            }
            break;
        }
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Build a router exposing `GET /ws`: each accepted connection is upgraded and
/// handed to `handler` as a fresh [`WsServerTransport`]. Unlike
/// `transport_router`'s `/poll`+`/push`, one WebSocket connection is one
/// session for its whole lifetime — there is no reconnect/resume layer here,
/// a dropped socket just ends the session.
pub fn ws_router<F, Fut>(cfg: &Config, handler: F) -> Router
where
    F: Fn(WsServerTransport) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let max_message = cfg.transport.max_message_bytes as usize;
    let cfg = Arc::new(cfg.transport.ws.clone());
    Router::new().route(
        "/ws",
        get(
            move |headers: HeaderMap, extensions: Extensions, upgrade: WebSocketUpgrade| {
                let handler = handler.clone();
                let cfg = cfg.clone();
                let remote = super::remote_of(&headers, &extensions);
                async move {
                    upgrade
                        .max_message_size(max_message)
                        .max_frame_size(max_message)
                        .on_upgrade(move |socket| {
                            handler(WsServerTransport::from_socket(socket, &cfg, remote))
                        })
                }
            },
        ),
    )
}

/// The handler-facing per-connection transport for one `/ws` session.
pub struct WsServerTransport {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    deliver_rx: mpsc::Receiver<Vec<u8>>,
    owner: Owner,
    remote: Option<String>,
    flushed: oneshot::Receiver<()>,
}

impl WsServerTransport {
    fn from_socket(socket: WebSocket, cfg: &WsConfig, remote: Option<String>) -> Self {
        let (write, read) = socket.split();
        let cap = cfg.channel_capacity as usize;
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (deliver_tx, deliver_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (owner, released) = oneshot::channel::<()>();
        let (flushed_tx, flushed) = oneshot::channel();
        let reading = read_frames(read, deliver_tx, |msg| match msg {
            AxumMessage::Binary(bytes) => Some(bytes.to_vec()),
            _ => None,
        });
        tokio::spawn(run_socket(
            server_writer(write, outbound_rx),
            reading,
            released,
            ms(cfg.close_grace_ms),
            flushed_tx,
        ));
        WsServerTransport {
            outbound_tx,
            deliver_rx,
            owner: Arc::new(owner),
            remote,
            flushed,
        }
    }
}

#[async_trait]
impl Transport for WsServerTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.outbound_tx
            .send(msg)
            .await
            .map_err(|_| anyhow!("ws server pump stopped"))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.deliver_rx.recv().await)
    }

    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let WsServerTransport {
            outbound_tx,
            deliver_rx,
            owner,
            remote: _,
            flushed,
        } = *self;
        (
            Box::new(ChannelSink::new(outbound_tx, Some(owner.clone())).flushed(flushed)),
            Box::new(ChannelSource::new(deliver_rx, Some(owner))),
        )
    }
    fn name(&self) -> &'static str {
        "ws"
    }

    fn remote(&self) -> Option<&str> {
        self.remote.as_deref()
    }
}

/// Drains outbound app messages onto the wire as binary frames.
async fn server_writer(
    mut write: SplitSink<WebSocket, AxumMessage>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
) {
    while let Some(payload) = outbound_rx.recv().await {
        if write
            .send(AxumMessage::Binary(payload.into()))
            .await
            .is_err()
        {
            return;
        }
    }
    let _ = write.close().await; // transport handle dropped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::secure::SecureChannel;
    use tokio_tungstenite::client_async;

    #[tokio::test]
    async fn noise_handshake_and_echo_over_ws() {
        let server_kp = keys::generate().unwrap();
        let client_kp = keys::generate().unwrap();
        let server_priv = server_kp.private.clone();
        let client_pub = client_kp.public.clone();

        let router = ws_router(&Config::DEFAULT, move |t| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let mut chan =
                    SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                        .await
                        .expect("responder handshake");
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
        let client_t = WsClientTransport::connect(&base, &Config::DEFAULT)
            .await
            .unwrap();
        let mut chan = SecureChannel::initiator(
            Box::new(client_t),
            &client_kp.private,
            &server_kp.public,
            &[],
        )
        .await
        .expect("initiator handshake");

        chan.send(b"hi over ws").await.unwrap();
        let reply = chan.recv().await.unwrap().unwrap();
        assert_eq!(reply, b"echo:hi over ws");
    }

    /// Reads raw bytes off `tcp` (below the WebSocket layer, so nothing is
    /// ever answered) until it closes; panics if it is still open after `within`.
    async fn expect_tcp_closed(tcp: &TcpStream, within: Duration) {
        let deadline = tokio::time::Instant::now() + within;
        let mut buf = [0u8; 1024];
        loop {
            tokio::time::timeout_at(deadline, tcp.readable())
                .await
                .unwrap_or_else(|_| panic!("socket still open {within:?} after release"))
                .unwrap();
            match tcp.try_read(&mut buf) {
                Ok(0) => return,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return,
            }
        }
    }

    fn close_grace() -> Duration {
        ms(WsConfig::DEFAULT.close_grace_ms)
    }

    #[tokio::test]
    async fn client_socket_closes_after_release_even_if_the_server_never_answers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(tcp).await.unwrap()
        });
        let client = WsClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
            .await
            .unwrap();
        let frozen = server.await.unwrap();
        drop(client);
        expect_tcp_closed(frozen.get_ref(), close_grace() + Duration::from_secs(3)).await;
    }

    #[tokio::test]
    async fn server_socket_closes_after_release_even_if_the_client_never_answers() {
        let router = ws_router(
            &Config::DEFAULT,
            |t: WsServerTransport| async move { drop(t) },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (frozen, _) = client_async(format!("ws://{addr}/ws"), tcp).await.unwrap();
        expect_tcp_closed(frozen.get_ref(), close_grace() + Duration::from_secs(3)).await;
    }

    async fn serve(router: Router) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        addr
    }

    const BOUND: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn server_takes_a_full_noise_message_and_refuses_a_larger_one() {
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<Option<usize>>();
        let router = ws_router(&Config::DEFAULT, move |mut t: WsServerTransport| {
            let got_tx = got_tx.clone();
            async move {
                while let Ok(Some(msg)) = t.recv().await {
                    let _ = got_tx.send(Some(msg.len()));
                }
                let _ = got_tx.send(None);
            }
        });
        let addr = serve(router).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        let noise_max = crate::secure::NOISE_MSG_MAX;
        ws.send(Message::Binary(vec![0; noise_max].into()))
            .await
            .unwrap();
        let got = tokio::time::timeout(BOUND, got_rx.recv()).await.unwrap();
        assert_eq!(got, Some(Some(noise_max)));

        let too_big = Config::DEFAULT.transport.max_message_bytes as usize + 1;
        let _ = ws.send(Message::Binary(vec![0; too_big].into())).await;
        let got = tokio::time::timeout(BOUND, got_rx.recv()).await.unwrap();
        assert_eq!(got, Some(None), "an oversized message was delivered");
    }

    #[tokio::test]
    async fn client_refuses_a_message_larger_than_the_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let too_big = Config::DEFAULT.transport.max_message_bytes as usize + 1;
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.send(Message::Binary(vec![0; too_big].into())).await;
            ws
        });
        let mut client = WsClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
            .await
            .unwrap();
        let got = tokio::time::timeout(BOUND, client.recv()).await.unwrap();
        assert!(
            matches!(got, Ok(None)),
            "an oversized message was delivered"
        );
        drop(server);
    }

    /// One message in two frames, each under `transport.max_message_bytes`,
    /// together over it.
    fn fragmented() -> [Message; 2] {
        use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
        use tokio_tungstenite::tungstenite::protocol::frame::Frame;
        let half = Config::DEFAULT.transport.max_message_bytes as usize / 2 + 1;
        [
            Message::Frame(Frame::message(
                vec![0; half],
                OpCode::Data(Data::Binary),
                false,
            )),
            Message::Frame(Frame::message(
                vec![0; half],
                OpCode::Data(Data::Continue),
                true,
            )),
        ]
    }

    #[tokio::test]
    async fn server_refuses_a_message_over_the_limit_in_frames_under_it() {
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<Option<usize>>();
        let router = ws_router(&Config::DEFAULT, move |mut t: WsServerTransport| {
            let got_tx = got_tx.clone();
            async move {
                while let Ok(Some(msg)) = t.recv().await {
                    let _ = got_tx.send(Some(msg.len()));
                }
                let _ = got_tx.send(None);
            }
        });
        let addr = serve(router).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        for frame in fragmented() {
            let _ = ws.send(frame).await;
        }
        let got = tokio::time::timeout(BOUND, got_rx.recv()).await.unwrap();
        assert_eq!(got, Some(None), "an oversized message was delivered");
    }

    #[tokio::test]
    async fn client_refuses_a_message_over_the_limit_in_frames_under_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            for frame in fragmented() {
                let _ = ws.send(frame).await;
            }
            ws
        });
        let mut client = WsClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
            .await
            .unwrap();
        let got = tokio::time::timeout(BOUND, client.recv()).await.unwrap();
        assert!(
            matches!(got, Ok(None)),
            "an oversized message was delivered"
        );
        drop(server);
    }
}
