//! In-memory duplex transport, used to exercise the layers above it (Noise, mux)
//! without any network or proxy in the loop.

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::sync::mpsc;

use super::{ChannelSink, ChannelSource, Transport, TransportSink, TransportSource};

pub struct MemTransport {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

/// Create a connected pair of transports; a message sent on one is received on
/// the other.
pub fn duplex() -> (MemTransport, MemTransport) {
    let (tx_a, rx_b) = mpsc::channel(16);
    let (tx_b, rx_a) = mpsc::channel(16);
    (
        MemTransport { tx: tx_a, rx: rx_a },
        MemTransport { tx: tx_b, rx: rx_b },
    )
}

#[async_trait]
impl Transport for MemTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.tx
            .send(msg)
            .await
            .map_err(|_| anyhow!("mem transport peer dropped"))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.rx.recv().await)
    }

    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let MemTransport { tx, rx } = *self;
        (
            Box::new(ChannelSink::new(tx, None)),
            Box::new(ChannelSource::new(rx, None)),
        )
    }

    fn name(&self) -> &'static str {
        "mem"
    }
}
