//! Mux wire frames. The on-wire serialization format is chosen at the mux
//! milestone (M3); for now these are the logical frame types the mux layer
//! exchanges over the secure channel.

pub type StreamId = u32;

/// Max bytes per `Data` chunk. Kept well under the Noise per-message cap
/// (65535 bytes) so a single chunk always fits in one encrypted frame.
pub const MAX_CHUNK: usize = 16 * 1024;

/// Initial per-stream flow-control credit (bytes) granted to the peer.
pub const INITIAL_CREDIT: u32 = 256 * 1024;

/// One multiplexed control/data message. Many streams share one secure channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Open a new logical stream; the peer dials `dial` (an endpoint spec) on its side.
    Open { id: StreamId, dial: String },
    /// Payload bytes for an open stream.
    Data { id: StreamId, bytes: Vec<u8> },
    /// Grant the peer additional flow-control credit (bytes) for a stream.
    Credit { id: StreamId, bytes: u32 },
    /// Close a stream, optionally with an error reason.
    Close { id: StreamId, error: Option<String> },
    /// Liveness keepalive (sent well under the ~10s egress-proxy silence cutoff).
    Ping,
}
