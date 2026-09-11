//! The transport moves opaque, framed messages across the egress proxy.
//!
//! It is deliberately message-oriented (not a byte stream): Noise handshake and
//! transport messages are discrete, and the concrete HTTP transport carries them
//! as SSE events (down) and POST bodies (up), so a message boundary maps cleanly
//! onto each layer.
//!
//! Implementations to come:
//!   - `sse`: long-poll SSE down + POST up (the proxy-friendly default) — M2.
//!   - `mem`: in-memory duplex for tests (below).

use anyhow::Result;
use async_trait::async_trait;

#[async_trait]
pub trait Transport: Send {
    /// Send one opaque message to the peer.
    async fn send(&mut self, msg: Vec<u8>) -> Result<()>;
    /// Receive the next message, or `None` when the channel is closed.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>>;
}

pub mod http;
pub mod mem;
pub mod reliable;
