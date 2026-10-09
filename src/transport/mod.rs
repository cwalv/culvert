//! The transport moves opaque, framed messages across the egress proxy.
//!
//! It is deliberately message-oriented (not a byte stream): Noise handshake and
//! transport messages are discrete, and the concrete HTTP transport carries them
//! as SSE events (down) and POST bodies (up), so a message boundary maps cleanly
//! onto each layer.
//!
//! A [`Transport`] can [`split`](Transport::split) into independent
//! [`TransportSink`]/[`TransportSource`] halves so the send and receive
//! directions can be driven from separate tasks concurrently (used by the mux to
//! avoid head-of-line blocking). Every concrete transport here is channel-backed,
//! so the two halves are genuinely independent.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[async_trait]
pub trait Transport: Send {
    /// Send one opaque message to the peer.
    async fn send(&mut self, msg: Vec<u8>) -> Result<()>;
    /// Receive the next message, or `None` when the channel is closed.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>>;
    /// Split into independent send/receive halves for concurrent use.
    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>);
    /// What the peer is told this session runs over.
    fn name(&self) -> &'static str;
    /// The peer has proved its key: release what is held only for
    /// unauthenticated peers.
    fn authenticated(&mut self) {}
    /// Server only: where the peer connected from, for the operator.
    fn remote(&self) -> Option<&str> {
        None
    }
}

/// Where an HTTP request came from: the socket's peer, and the client a
/// reverse proxy names in `X-Forwarded-For`. The header is the client's word
/// unless a proxy set it, so it is only ever shown, never trusted.
pub fn remote_of(headers: &HeaderMap, extensions: &Extensions) -> Option<String> {
    let socket = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.to_string());
    let forwarded = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    match (forwarded, socket) {
        (Some(client), Some(socket)) => Some(format!("{client} via {socket}")),
        (Some(client), None) => Some(client.to_string()),
        (None, socket) => socket,
    }
}

/// The send half of a split [`Transport`].
#[async_trait]
pub trait TransportSink: Send {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()>;
}

/// The receive half of a split [`Transport`].
#[async_trait]
pub trait TransportSource: Send {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>>;
}

/// Aborts a background task when the last holder drops. Shared by both halves of
/// a transport that owns a pump task, so the pump lives until neither half remains.
pub struct AbortOnDrop(pub JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Whatever a transport's background tasks need to know it still has users;
/// shared by its halves and dropped with the last of them.
pub type Owner = Arc<dyn Send + Sync>;

/// Channel-backed send half shared by every concrete transport.
pub struct ChannelSink {
    tx: mpsc::Sender<Vec<u8>>,
    _owner: Option<Owner>,
}

/// Channel-backed receive half shared by every concrete transport.
pub struct ChannelSource {
    rx: mpsc::Receiver<Vec<u8>>,
    _owner: Option<Owner>,
}

impl ChannelSink {
    pub fn new(tx: mpsc::Sender<Vec<u8>>, owner: Option<Owner>) -> Self {
        ChannelSink { tx, _owner: owner }
    }
}

impl ChannelSource {
    pub fn new(rx: mpsc::Receiver<Vec<u8>>, owner: Option<Owner>) -> Self {
        ChannelSource { rx, _owner: owner }
    }
}

#[async_trait]
impl TransportSink for ChannelSink {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.tx
            .send(msg)
            .await
            .map_err(|_| anyhow!("transport sink closed"))
    }
}

#[async_trait]
impl TransportSource for ChannelSource {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.rx.recv().await)
    }
}

pub mod http;
pub mod mem;
pub mod reliable;
pub mod ws;
