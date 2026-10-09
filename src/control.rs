//! The control socket of a running `serve` or `connect`: `culvert stdio`
//! asks it for one stream to an endpoint on the peer, carried over the live
//! main session as a forwarded connection is.
//!
//! The caller sends one JSON [`Request`] line, then the stream's bytes as
//! they are, and shuts down its write half at its EOF. The daemon answers in
//! frames, each a tag byte, a big-endian `u32` length and the payload:
//! [`DATA`] (bytes from the peer), [`EOF`] (the peer sent its last byte) and
//! last [`END`], a JSON [`End`] saying how the stream ended. The answer is
//! framed because the session can go down after bytes have flowed, and the
//! caller must still tell that from a clean end.

use std::convert::Infallible;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::config::{ms, ControlConfig, ForwardConfig};
use crate::forward::{Endpoint, Endpoints, Listeners, NotCarried, Relayed};
use crate::metrics::ForwardStat;
use crate::session::SessionConfig;

pub const DATA: u8 = 0;
pub const EOF: u8 = 1;
pub const END: u8 = 2;

/// Most bytes of a request line, newline included.
pub const MAX_REQUEST_BYTES: usize = 4096;

/// Most bytes of an [`End`] payload.
pub const MAX_END_BYTES: usize = 64 * 1024;

/// Why a stream is not carried over a peer that predates stdio streams.
pub const OLD_PEER_REASON: &str = "the peer's build predates stdio streams: it may dial endpoints its --allow-dial does not list and cannot say why it refused one; upgrade it";

/// What a stdio stream's events name as its listener.
pub const LISTEN_LABEL: &str = "stdio";

/// No session came up within `forward.session_wait_ms`, or this process
/// let go of its forwards (another client is the main one, or it is
/// stopping).
pub const NO_SESSION: &str = "no_session";

/// The request was missing, late or malformed.
pub const BAD_REQUEST: &str = "bad_request";

/// The peer's build predates stdio streams: it may dial endpoints its
/// `--allow-dial` does not list, and a refusal from it reads as a clean
/// end.
pub const OLD_PEER: &str = "old_peer";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// The endpoint the peer dials, as in a forward's `peer:` target.
    pub dial: String,
}

/// How a stream ended: no cause for a clean end of both directions, else an
/// event cause name or [`NO_SESSION`] / [`BAD_REQUEST`] / [`OLD_PEER`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub cause: Option<String>,
    pub reason: Option<String>,
}

impl End {
    fn failed(cause: &str, reason: impl Into<String>) -> End {
        End {
            cause: Some(cause.to_string()),
            reason: Some(reason.into()),
        }
    }

    fn of(relayed: &Relayed) -> End {
        match &relayed.failed {
            None => End::default(),
            Some((cause, reason)) => End::failed(cause.as_str(), reason.clone()),
        }
    }
}

/// One frame's bytes.
pub fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A bound control socket. Dropping it closes it and removes its path while
/// that is still the socket bound here.
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl ControlSocket {
    /// Binds `cfg.socket`, or nothing when it is empty. The socket is mode
    /// 0770 and owned by `cfg.group` from the moment its path exists: it is
    /// created in a fresh owner-only directory beside the path, given its
    /// mode and group there, and renamed into place. A path holding anything
    /// but a socket, or a socket something listens on, is left alone.
    pub fn bind(cfg: &ControlConfig) -> Result<Option<ControlSocket>> {
        if cfg.socket.is_empty() {
            return Ok(None);
        }
        let path = PathBuf::from(&cfg.socket);
        let gid = group_id(&cfg.group)?;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                bail!(
                    "control socket {}: the path exists and is not a socket",
                    path.display()
                )
            }
            Ok(_) if std::os::unix::net::UnixStream::connect(&path).is_ok() => {
                bail!(
                    "control socket {}: another process is listening on it",
                    path.display()
                )
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => bail!("control socket {}: {e}", path.display()),
        }
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let staging = dir.join(format!(
            ".culvert-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging)
            .with_context(|| format!("control socket: create {}", staging.display()))?;
        let staged = staging.join("s");
        let bound = stage(&staged, &path, gid);
        let _ = std::fs::remove_file(&staged);
        let _ = std::fs::remove_dir(&staging);
        let listener = bound.with_context(|| format!("control socket {}", path.display()))?;
        let meta = std::fs::metadata(&path)
            .with_context(|| format!("control socket {}", path.display()))?;
        listener.set_nonblocking(true)?;
        Ok(Some(ControlSocket {
            listener: UnixListener::from_std(listener)?,
            path,
            identity: (meta.dev(), meta.ino()),
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Binds at `staged`, sets its group and mode, and moves it to `path`.
fn stage(staged: &Path, path: &Path, gid: Option<u32>) -> Result<std::os::unix::net::UnixListener> {
    let listener = std::os::unix::net::UnixListener::bind(staged)
        .with_context(|| format!("bind {}", staged.display()))?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(staged, None, Some(gid)).with_context(|| {
            format!("give it group {gid} (this process must be a member of the group)")
        })?;
    }
    std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o770))
        .context("set its mode")?;
    std::fs::rename(staged, path).with_context(|| format!("move it to {}", path.display()))?;
    Ok(listener)
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        let now = std::fs::metadata(&self.path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        if now == Some(self.identity) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// `group` as a gid: a number, or a name from `/etc/group`; `None` for
/// empty.
fn group_id(group: &str) -> Result<Option<u32>> {
    if group.is_empty() {
        return Ok(None);
    }
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(Some(gid));
    }
    let groups = std::fs::read_to_string("/etc/group").context("read /etc/group")?;
    groups
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            (fields.next()? == group).then(|| fields.nth(1)?.parse::<u32>().ok())?
        })
        .map(Some)
        .with_context(|| format!("control.group: no group named '{group}'"))
}

/// Serves `control` until the shutdown of `cfg` begins, then closes it.
/// Each request is carried over the session `cfg.listeners` publishes.
/// Never resolves.
pub async fn run(control: Option<ControlSocket>, cfg: &SessionConfig) -> Infallible {
    if let Some(control) = control {
        let desk = Desk {
            listeners: cfg.listeners.clone(),
            stat: cfg.metrics.forward(LISTEN_LABEL),
            forward: cfg.tuning.forward.clone(),
            request_timeout: ms(cfg.tuning.control.request_timeout_ms),
        };
        tracing::info!("control socket: {}", control.path.display());
        tokio::select! {
            never = serve(&control, &desk) => match never {},
            () = cfg.shutdown.begun() => {}
        }
    }
    std::future::pending().await
}

/// What every request on one control socket shares.
#[derive(Clone)]
struct Desk {
    listeners: Arc<Listeners>,
    stat: Arc<ForwardStat>,
    forward: ForwardConfig,
    request_timeout: Duration,
}

async fn serve(control: &ControlSocket, desk: &Desk) -> Infallible {
    loop {
        match control.listener.accept().await {
            Ok((conn, _)) => {
                let desk = desk.clone();
                tokio::spawn(async move { answer(conn, &desk).await });
            }
            Err(e) => tracing::warn!("control socket accept failed: {e}"),
        }
    }
}

/// Carries one request's stream and says how it ended.
async fn answer(conn: UnixStream, desk: &Desk) {
    let mut framed = Framed {
        conn: BufReader::new(conn),
        out: Vec::new(),
        sent: 0,
        eof_sent: false,
    };
    let request = tokio::time::timeout(desk.request_timeout, read_request(&mut framed.conn)).await;
    let end = match request {
        Err(_) => End::failed(
            BAD_REQUEST,
            format!("no request within {:?}", desk.request_timeout),
        ),
        Ok(Err(e)) => End::failed(BAD_REQUEST, format!("{e:#}")),
        Ok(Ok(dial)) => {
            let at = Endpoints {
                listen: Some(LISTEN_LABEL.to_string()),
                dial: dial.to_spec(),
            };
            match desk
                .listeners
                .carry(&mut framed, &at, &desk.stat, &desk.forward)
                .await
            {
                Ok(relayed) => End::of(&relayed),
                Err(NotCarried::NoSession) => {
                    tracing::debug!("stdio stream to {}: no session", at.dial);
                    End::failed(
                        NO_SESSION,
                        format!(
                            "no tunnel session within {:?}",
                            ms(desk.forward.session_wait_ms)
                        ),
                    )
                }
                Err(NotCarried::OldPeer) => {
                    tracing::warn!("stdio stream to {} refused: {OLD_PEER_REASON}", at.dial);
                    End::failed(OLD_PEER, OLD_PEER_REASON)
                }
            }
        }
    };
    let _ = framed.end(&end).await;
}

async fn read_request(conn: &mut BufReader<UnixStream>) -> Result<Endpoint> {
    let mut line = Vec::new();
    conn.take(MAX_REQUEST_BYTES as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if line.last() != Some(&b'\n') {
        bail!("the request line ended without a newline within {MAX_REQUEST_BYTES} bytes");
    }
    let request: Request = serde_json::from_slice(&line).context("parse the request")?;
    Endpoint::parse(&request.dial)
}

/// The control connection as a forwarded stream's local socket: reads are
/// the caller's bytes; writes go out as [`DATA`] frames and the write half's
/// shutdown as [`EOF`].
struct Framed {
    conn: BufReader<UnixStream>,
    /// A frame not yet written in full.
    out: Vec<u8>,
    sent: usize,
    eof_sent: bool,
}

impl Framed {
    fn poll_drain(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let n = ready!(Pin::new(self.conn.get_mut()).poll_write(cx, &self.out[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    async fn end(mut self, end: &End) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_drain(cx)).await?;
        let payload = serde_json::to_vec(end).expect("an End serializes");
        let conn = self.conn.get_mut();
        conn.write_all(&frame(END, &payload)).await?;
        conn.shutdown().await
    }
}

impl AsyncRead for Framed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.conn).poll_read(cx, buf)
    }
}

impl AsyncWrite for Framed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.out = frame(DATA, buf);
        // Written through at once where the socket has room; a remainder
        // goes out before the next frame or on flush.
        let _ = self.poll_drain(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(self.conn.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        if !self.eof_sent {
            self.out = frame(EOF, &[]);
            self.eof_sent = true;
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(self.conn.get_mut()).poll_flush(cx)
    }
}
