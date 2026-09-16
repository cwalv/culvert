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
//! `HttpClientTransport::build_client`'s proxy + cell CA bundle handling. A
//! periodic WS `Ping` keeps the link busy under the egress proxy's silence
//! cutoff even when the mux is otherwise idle. One inbound/outbound binary WS
//! frame maps to exactly one transport message.
//!
//! **Server** (`ws_router`): an axum `GET /ws` route; each accepted connection
//! is upgraded and handed to the session handler as a fresh
//! `WsServerTransport`, run alongside `transport_router`'s `/poll`+`/push`
//! routes so the server supports both transports simultaneously.

use std::env;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::extract::ws::{Message as AxumMessage, WebSocket, WebSocketUpgrade};
use axum::routing::get;
use axum::Router;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async, WebSocketStream};
use url::Url;

use super::{ChannelSink, ChannelSource, Transport, TransportSink, TransportSource};

/// Keepalive ping period: comfortably under the ~10s egress-proxy silence
/// cutoff, and well clear of the 8s SSE keepalive the fallback transport uses.
const PING_INTERVAL: Duration = Duration::from_secs(4);

/// Channel capacity between the pump tasks and the `Transport` handle,
/// matching the other transports.
const CHAN_CAP: usize = 64;

/// A type-erased async byte stream: either a bare TCP socket (`ws://`, tests
/// only) or a TLS stream over one (`wss://`, direct or proxied).
trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Full-duplex client transport over a single WebSocket connection.
///
/// Unlike `HttpClientTransport`'s reliable pump, the writer/reader tasks here
/// are not tied to this handle's `Drop` with a forceful abort: dropping the
/// handle drops `outbound_tx`, so the writer drains whatever is already
/// queued, sends a WS Close, and exits — which in turn makes the peer close
/// its side, ending the reader. An abort-on-drop would risk discarding a
/// just-sent message that hadn't reached the socket yet (this is exactly how
/// `ServerTransport` in `reliable.rs` behaves: no task-lifetime field at all).
pub struct WsClientTransport {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    deliver_rx: mpsc::Receiver<Vec<u8>>,
}

impl WsClientTransport {
    /// Connect to `<base_url>/ws`, swapping the scheme to `ws`/`wss`. Honors
    /// `https_proxy`/`http_proxy` via an HTTP `CONNECT` tunnel and the cell CA
    /// bundle (`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/`REQUESTS_CA_BUNDLE`) for the
    /// TLS leg.
    pub async fn connect(base_url: &str) -> Result<Self> {
        let ws_url = ws_url(base_url)?;
        let stream = dial_stream(&ws_url).await?;
        let (ws, _response) = client_async(ws_url.as_str(), stream)
            .await
            .context("websocket handshake")?;
        Ok(Self::from_stream(ws))
    }

    fn from_stream<S>(ws: WebSocketStream<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (write, read) = ws.split();
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);
        let (deliver_tx, deliver_rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);
        tokio::spawn(client_writer(write, outbound_rx));
        tokio::spawn(client_reader(read, deliver_tx));
        WsClientTransport {
            outbound_tx,
            deliver_rx,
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
        } = *self;
        (
            Box::new(ChannelSink::new(outbound_tx, None)),
            Box::new(ChannelSource::new(deliver_rx, None)),
        )
    }
}

/// Drains outbound app messages onto the wire as binary frames, and injects a
/// keepalive `Ping` on a timer so the link stays busy under the egress
/// proxy's silence cutoff even while the mux above is otherwise idle.
async fn client_writer<S>(
    mut write: SplitSink<WebSocketStream<S>, Message>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ping = tokio::time::interval(PING_INTERVAL);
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

/// Forwards inbound binary frames upward; drops other frame types (Ping/Pong
/// are answered automatically at the protocol level; Text/Close are not
/// transport messages) and ends the pump on close or error.
async fn client_reader<S>(
    mut read: SplitStream<WebSocketStream<S>>,
    deliver_tx: mpsc::Sender<Vec<u8>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(msg) = read.next().await {
        match msg {
            Ok(Message::Binary(bytes)) => {
                if deliver_tx.send(bytes.to_vec()).await.is_err() {
                    return;
                }
            }
            Ok(_) => continue,
            Err(_) => return,
        }
    }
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
async fn dial_stream(ws_url: &Url) -> Result<Box<dyn AsyncStream>> {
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
        Some(proxy_url) => connect_via_proxy(&proxy_url, &host, port).await?,
        None => TcpStream::connect((host.as_str(), port))
            .await
            .with_context(|| format!("TCP connect {host}:{port}"))?,
    };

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
async fn connect_via_proxy(proxy_url: &str, host: &str, port: u16) -> Result<TcpStream> {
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
        if buf.len() > 8192 {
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
pub fn ws_router<F, Fut>(handler: F) -> Router
where
    F: Fn(WsServerTransport) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    Router::new().route(
        "/ws",
        get(move |upgrade: WebSocketUpgrade| {
            let handler = handler.clone();
            async move {
                upgrade.on_upgrade(move |socket| handler(WsServerTransport::from_socket(socket)))
            }
        }),
    )
}

/// The handler-facing per-connection transport for one `/ws` session. Like
/// [`WsClientTransport`], the writer/reader tasks are not abort-on-drop: they
/// drain and close gracefully so a reply enqueued right before the handler
/// returns still reaches the socket.
pub struct WsServerTransport {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    deliver_rx: mpsc::Receiver<Vec<u8>>,
}

impl WsServerTransport {
    fn from_socket(socket: WebSocket) -> Self {
        let (write, read) = socket.split();
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);
        let (deliver_tx, deliver_rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);
        tokio::spawn(server_writer(write, outbound_rx));
        tokio::spawn(server_reader(read, deliver_tx));
        WsServerTransport {
            outbound_tx,
            deliver_rx,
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
        } = *self;
        (
            Box::new(ChannelSink::new(outbound_tx, None)),
            Box::new(ChannelSource::new(deliver_rx, None)),
        )
    }
}

/// Drains outbound app messages onto the wire as binary frames. The server
/// sends no keepalive of its own — only the client dials out through the
/// egress proxy that needs one.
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

/// Forwards inbound binary frames upward (Ping/Pong are answered
/// automatically by axum; Text/Close are not transport messages).
async fn server_reader(mut read: SplitStream<WebSocket>, deliver_tx: mpsc::Sender<Vec<u8>>) {
    while let Some(msg) = read.next().await {
        match msg {
            Ok(AxumMessage::Binary(bytes)) => {
                if deliver_tx.send(bytes.to_vec()).await.is_err() {
                    return;
                }
            }
            Ok(_) => continue,
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::secure::SecureChannel;

    #[tokio::test]
    async fn noise_handshake_and_echo_over_ws() {
        let server_kp = keys::generate().unwrap();
        let client_kp = keys::generate().unwrap();
        let server_priv = server_kp.private.clone();
        let client_pub = client_kp.public.clone();

        let router = ws_router(move |t| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let mut chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub)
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
        let client_t = WsClientTransport::connect(&base).await.unwrap();
        let mut chan =
            SecureChannel::initiator(Box::new(client_t), &client_kp.private, &server_kp.public)
                .await
                .expect("initiator handshake");

        chan.send(b"hi over ws").await.unwrap();
        let reply = chan.recv().await.unwrap().unwrap();
        assert_eq!(reply, b"echo:hi over ws");
    }
}
