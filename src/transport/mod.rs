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
use std::sync::{Arc, OnceLock};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};
use tokio::sync::{mpsc, oneshot};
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
    /// Where the peer is, for the operator: on the server where it connected
    /// from, on the client the URL dialed.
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
    /// Ends the send direction once every message sent is on the network,
    /// or as far toward it as the transport can tell; nothing is sent after.
    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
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

/// Why a link ended, when it ended for a reason of its own rather than the
/// peer hanging up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEnd {
    /// The server holds no session to resume: it restarted, or expired it.
    SessionGone,
    /// No `/poll` resumed the session within `reliable.session_grace_ms`.
    Expired,
    /// The peer left `reliable.max_unacked_bytes` unacked.
    Overflow,
    /// The server sent an sse event too long to carry one message of
    /// `transport.max_message_bytes`.
    Oversized,
}

impl std::fmt::Display for LinkEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LinkEnd::SessionGone => {
                "the server holds no session to resume (it restarted or expired it)"
            }
            LinkEnd::Expired => "no /poll resumed the session within reliable.session_grace_ms",
            LinkEnd::Overflow => "unacked bytes reached reliable.max_unacked_bytes",
            LinkEnd::Oversized => {
                "the server sent an sse event longer than one message of transport.max_message_bytes"
            }
        })
    }
}

impl std::error::Error for LinkEnd {}

/// Where a transport's pump records why it ended, set before the pump lets
/// go of its channels; the halves then fail with it.
pub type EndSlot = Arc<OnceLock<LinkEnd>>;

fn ended(slot: &Option<EndSlot>) -> Option<anyhow::Error> {
    slot.as_ref()?.get().map(|end| anyhow::Error::new(*end))
}

/// A closed channel's send error: why the link ended, if it says.
pub(crate) fn send_closed(slot: &EndSlot, otherwise: &str) -> anyhow::Error {
    ended(&Some(slot.clone())).unwrap_or_else(|| anyhow!("{otherwise}"))
}

/// A closed channel's receive result: why the link ended, if it says.
pub(crate) fn recv_closed(slot: &EndSlot) -> Result<Option<Vec<u8>>> {
    ended(&Some(slot.clone())).map_or(Ok(None), Err)
}

/// Channel-backed send half shared by every concrete transport.
pub struct ChannelSink {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    _owner: Option<Owner>,
    ended: Option<EndSlot>,
    flushed: Option<oneshot::Receiver<()>>,
}

/// Channel-backed receive half shared by every concrete transport.
pub struct ChannelSource {
    rx: mpsc::Receiver<Vec<u8>>,
    _owner: Option<Owner>,
    ended: Option<EndSlot>,
}

impl ChannelSink {
    pub fn new(tx: mpsc::Sender<Vec<u8>>, owner: Option<Owner>) -> Self {
        ChannelSink {
            tx: Some(tx),
            _owner: owner,
            ended: None,
            flushed: None,
        }
    }

    /// Fails with what `slot` holds once the channel closes.
    pub fn ending(mut self, slot: EndSlot) -> Self {
        self.ended = Some(slot);
        self
    }

    /// [`TransportSink::close`] waits for `flushed`, which the pump draining
    /// the channel fires (or drops) once it has put the last message on the
    /// network after the channel closed.
    pub fn flushed(mut self, flushed: oneshot::Receiver<()>) -> Self {
        self.flushed = Some(flushed);
        self
    }
}

impl ChannelSource {
    pub fn new(rx: mpsc::Receiver<Vec<u8>>, owner: Option<Owner>) -> Self {
        ChannelSource {
            rx,
            _owner: owner,
            ended: None,
        }
    }

    /// Fails with what `slot` holds once the channel closes.
    pub fn ending(mut self, slot: EndSlot) -> Self {
        self.ended = Some(slot);
        self
    }
}

#[async_trait]
impl TransportSink for ChannelSink {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        let sent = match &self.tx {
            Some(tx) => tx.send(msg).await.is_ok(),
            None => false,
        };
        match sent {
            true => Ok(()),
            false => Err(ended(&self.ended).unwrap_or_else(|| anyhow!("transport sink closed"))),
        }
    }

    async fn close(&mut self) -> Result<()> {
        self.tx = None;
        if let Some(flushed) = self.flushed.take() {
            let _ = flushed.await;
        }
        Ok(())
    }
}

#[async_trait]
impl TransportSource for ChannelSource {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self.rx.recv().await {
            Some(msg) => Ok(Some(msg)),
            None => ended(&self.ended).map_or(Ok(None), Err),
        }
    }
}

pub mod http;
pub mod mem;
pub mod reliable;
pub mod ws;
