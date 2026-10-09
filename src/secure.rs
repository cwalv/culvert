//! The secure channel: a Noise_XK session layered on top of a `Transport`.
//!
//! `Noise_XK_25519_ChaChaPoly_BLAKE2s` gives us:
//!   - the initiator (client) knows and pins the responder's (server's) static
//!     key up front (`K`),
//!   - the initiator transmits its own static key mid-handshake (`X`), which the
//!     responder checks against the pinned peer key,
//!   - ephemeral ECDH on both sides for forward secrecy.
//!
//! Both proxies on the path (the cell's egress proxy, our nginx) see only the
//! ciphertext this layer produces.

use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use snow::{Builder, HandshakeState, TransportState};

use crate::keys;
use crate::transport::{Transport, TransportSink, TransportSource};

pub const NOISE_PARAMS: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2s";

/// Fixed by the Noise spec, not tunable.
pub const NOISE_MSG_MAX: usize = 65535;
pub const TAG_LEN: usize = 16;

/// Largest plaintext one Noise transport message carries.
pub const MAX_PLAINTEXT: usize = NOISE_MSG_MAX - TAG_LEN;

pub struct SecureChannel {
    transport: Box<dyn Transport>,
    noise: TransportState,
    peer_hello: Vec<u8>,
    session_id: String,
}

/// Bytes of the handshake hash that name a session.
const SESSION_ID_BYTES: usize = 8;

/// The session's name, the same on both ends: the start of the Noise
/// handshake hash, which the spec makes unique per session and not secret.
fn session_id(hs: &HandshakeState) -> String {
    hs.get_handshake_hash()[..SESSION_ID_BYTES]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A message from the peer that does not authenticate under the session key.
#[derive(Debug)]
pub struct DecryptError(snow::Error);

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "decrypt failed: {}", self.0)
    }
}

impl std::error::Error for DecryptError {}

/// What to check when the server does not answer handshake message 1: under
/// XK it cannot read it unless the client pinned the server's key, and it
/// ends the attempt unless it pins the client's.
pub fn wrong_key_hint(local_private: &[u8], remote_public: &[u8]) -> String {
    format!(
        "check that --peer-pub ({}) is the server's public key, and that the server's \
         --peer-pub is this client's ({})",
        keys::encode(remote_public),
        keys::encode(&keys::public_of(local_private))
    )
}

/// What to check when the server hangs up after handshake message 3: it read
/// message 1, so the client pinned its key, and it ends the attempt of a
/// client whose key it does not pin.
pub fn unpinned_client_hint(local_private: &[u8]) -> String {
    format!(
        "check that this client's public key ({}, from --our-key) is the one the server's \
         --peer-pub pins",
        keys::encode(&keys::public_of(local_private))
    )
}

impl SecureChannel {
    /// Client side of the handshake. Pins `remote_public` (the server's static
    /// key). `hello` rides in message 3, once the peer is authenticated.
    pub async fn initiator(
        transport: Box<dyn Transport>,
        local_private: &[u8],
        remote_public: &[u8],
        hello: &[u8],
    ) -> Result<Self> {
        Self::initiate(transport, local_private, remote_public)
            .await?
            .finish(hello)
            .await
    }

    /// [`SecureChannel::initiator`] up to the responder's hello: dropping the
    /// result instead of finishing leaves the responder short of message 3,
    /// so it never establishes the session.
    pub async fn initiate(
        mut transport: Box<dyn Transport>,
        local_private: &[u8],
        remote_public: &[u8],
    ) -> Result<Initiating> {
        let params = NOISE_PARAMS.parse().context("parse noise params")?;
        let mut hs = Builder::new(params)
            .local_private_key(local_private)
            .remote_public_key(remote_public)
            .build_initiator()
            .context("build initiator")?;

        let mut buf = vec![0u8; NOISE_MSG_MAX];
        // -> e, es
        let n = hs.write_message(&[], &mut buf)?;
        transport.send(buf[..n].to_vec()).await?;
        // <- e, ee
        let hint = || wrong_key_hint(local_private, remote_public);
        let msg = transport
            .recv()
            .await
            .with_context(|| format!("no handshake message 2 from the server: {}", hint()))?
            .ok_or_else(|| anyhow!("the server hung up before handshake message 2: {}", hint()))?;
        let n = hs.read_message(&msg, &mut buf)?;
        let peer_hello = buf[..n].to_vec();
        Ok(Initiating {
            transport,
            hs,
            peer_hello,
        })
    }

    /// Server side of the handshake. Verifies the connecting client's static key
    /// equals the pinned `expected_peer_public`. `hello` rides in message 2.
    pub async fn responder(
        mut transport: Box<dyn Transport>,
        local_private: &[u8],
        expected_peer_public: &[u8],
        hello: &[u8],
    ) -> Result<Self> {
        let params = NOISE_PARAMS.parse().context("parse noise params")?;
        let mut hs = Builder::new(params)
            .local_private_key(local_private)
            .build_responder()
            .context("build responder")?;

        let mut buf = vec![0u8; NOISE_MSG_MAX];
        // -> e, es
        let msg = transport
            .recv()
            .await?
            .ok_or_else(|| anyhow!("handshake closed before message 1"))?;
        hs.read_message(&msg, &mut buf).with_context(|| {
            format!(
                "handshake message 1 does not decrypt: the client's --peer-pub is not this \
                 server's public key ({})",
                keys::encode(&keys::public_of(local_private))
            )
        })?;
        // <- e, ee
        let n = hs.write_message(hello, &mut buf)?;
        transport.send(buf[..n].to_vec()).await?;
        // -> s, se
        let msg = transport
            .recv()
            .await?
            .ok_or_else(|| anyhow!("handshake closed before message 3"))?;
        let n = hs.read_message(&msg, &mut buf)?;
        let peer_hello = buf[..n].to_vec();

        let remote = hs
            .get_remote_static()
            .ok_or_else(|| anyhow!("no client static key after handshake"))?;
        if remote != expected_peer_public {
            bail!(
                "peer key mismatch: the client presented {}, but --peer-pub pins {}; \
                 check --peer-pub",
                keys::encode(remote),
                keys::encode(expected_peer_public)
            );
        }
        transport.authenticated();

        let session_id = session_id(&hs);
        let noise = hs.into_transport_mode().context("enter transport mode")?;
        Ok(Self {
            transport,
            noise,
            peer_hello,
            session_id,
        })
    }

    /// The handshake payload the peer sent; empty from builds that send none.
    pub fn peer_hello(&self) -> &[u8] {
        &self.peer_hello
    }

    /// This session's name, the same on both ends.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub async fn send(&mut self, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > MAX_PLAINTEXT {
            bail!(
                "message too large for one noise frame: {} bytes (max {})",
                plaintext.len(),
                MAX_PLAINTEXT
            );
        }
        let mut buf = vec![0u8; plaintext.len() + TAG_LEN];
        let n = self.noise.write_message(plaintext, &mut buf)?;
        self.transport.send(buf[..n].to_vec()).await
    }

    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(ciphertext) = self.transport.recv().await? else {
            return Ok(None);
        };
        let mut buf = vec![0u8; ciphertext.len()];
        let n = self
            .noise
            .read_message(&ciphertext, &mut buf)
            .map_err(DecryptError)?;
        buf.truncate(n);
        Ok(Some(buf))
    }

    /// Split into independent send/receive halves that can run in separate
    /// tasks. Noise transport mode keeps independent per-direction cipher
    /// states, so the shared [`TransportState`] is locked only for the fast
    /// encrypt/decrypt call and released before any transport I/O await — the
    /// two directions never block each other on the wire.
    pub fn into_split(self) -> (SecureWriter, SecureReader) {
        let (sink, source) = self.transport.split();
        let noise = Arc::new(Mutex::new(self.noise));
        (
            SecureWriter {
                noise: noise.clone(),
                sink,
            },
            SecureReader { noise, source },
        )
    }
}

/// A client handshake that has read the responder's hello and not yet sent
/// its own.
pub struct Initiating {
    transport: Box<dyn Transport>,
    hs: HandshakeState,
    peer_hello: Vec<u8>,
}

impl Initiating {
    /// The responder's handshake payload.
    pub fn peer_hello(&self) -> &[u8] {
        &self.peer_hello
    }

    /// Send message 3 carrying `hello`.
    pub async fn finish(mut self, hello: &[u8]) -> Result<SecureChannel> {
        let mut buf = vec![0u8; NOISE_MSG_MAX];
        // -> s, se
        let n = self.hs.write_message(hello, &mut buf)?;
        self.transport.send(buf[..n].to_vec()).await?;
        let session_id = session_id(&self.hs);
        let noise = self
            .hs
            .into_transport_mode()
            .context("enter transport mode")?;
        Ok(SecureChannel {
            transport: self.transport,
            noise,
            peer_hello: self.peer_hello,
            session_id,
        })
    }
}

/// The send half of a split [`SecureChannel`].
pub struct SecureWriter {
    noise: Arc<Mutex<TransportState>>,
    sink: Box<dyn TransportSink>,
}

/// The receive half of a split [`SecureChannel`].
pub struct SecureReader {
    noise: Arc<Mutex<TransportState>>,
    source: Box<dyn TransportSource>,
}

impl SecureWriter {
    pub async fn send(&mut self, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > MAX_PLAINTEXT {
            bail!(
                "message too large for one noise frame: {} bytes (max {})",
                plaintext.len(),
                MAX_PLAINTEXT
            );
        }
        // Lock only for the encrypt; release before the transport I/O await.
        let ciphertext = {
            let mut noise = self.noise.lock().unwrap();
            let mut buf = vec![0u8; plaintext.len() + TAG_LEN];
            let n = noise.write_message(plaintext, &mut buf)?;
            buf.truncate(n);
            buf
        };
        self.sink.send(ciphertext).await
    }

    /// Hand everything sent to the network and end this direction.
    pub async fn close(&mut self) -> Result<()> {
        self.sink.close().await
    }
}

impl SecureReader {
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(ciphertext) = self.source.recv().await? else {
            return Ok(None);
        };
        // Lock only for the decrypt; the transport read already happened above.
        let mut noise = self.noise.lock().unwrap();
        let mut buf = vec![0u8; ciphertext.len()];
        let n = noise
            .read_message(&ciphertext, &mut buf)
            .map_err(DecryptError)?;
        buf.truncate(n);
        Ok(Some(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::mem;

    #[tokio::test]
    async fn noise_xk_roundtrip_and_pinning() {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = mem::duplex();

        let client_fut =
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, b"from-c");
        let server_fut =
            SecureChannel::responder(Box::new(b), &server.private, &client.public, b"from-s");
        let (c, s) = tokio::join!(client_fut, server_fut);
        let mut client_chan = c.expect("client handshake");
        let mut server_chan = s.expect("server handshake");
        assert_eq!(client_chan.peer_hello(), b"from-s");
        assert_eq!(server_chan.peer_hello(), b"from-c");

        client_chan.send(b"hello over noise").await.unwrap();
        assert_eq!(
            server_chan.recv().await.unwrap().unwrap(),
            b"hello over noise"
        );
        server_chan.send(b"reply").await.unwrap();
        assert_eq!(client_chan.recv().await.unwrap().unwrap(), b"reply");
    }

    #[tokio::test]
    async fn server_rejects_unpinned_client() {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let attacker = crate::keys::generate().unwrap();
        let (a, b) = mem::duplex();

        // client uses its real key, but the server pins a different one.
        let client_fut =
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]);
        let server_fut =
            SecureChannel::responder(Box::new(b), &server.private, &attacker.public, &[]);
        let (_c, s) = tokio::join!(client_fut, server_fut);
        let err = format!("{:#}", s.err().expect("an unpinned client was accepted"));
        assert!(err.contains(&keys::encode(&client.public)), "{err}");
        assert!(err.contains(&keys::encode(&attacker.public)), "{err}");
        assert!(err.contains("--peer-pub"), "{err}");
    }
}
