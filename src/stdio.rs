//! One stream piped through this process's stdin and stdout: `culvert
//! stdio`, through the control socket of the `serve` or `connect` running on
//! this host, and `culvert connect --stdio`, over a side session of its own.
//! Either half-closes each way at that direction's EOF and exits with an
//! [`Exit`] code once both directions have ended.

use std::io;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::cli::{ConnectArgs, StdioArgs};
use crate::config::{ms, Config};
use crate::connect;
use crate::control::{self, End, Request};
use crate::forward::{self, Endpoint, Endpoints, Relayed};
use crate::hello::SessionRole;
use crate::proto::{Bye, Cause as ProtoCause};
use crate::session::{self, SessionConfig, Shutdown};

/// How a stdio stream ended, as the process's exit code. stderr names the
/// cause of every code but 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// 0: both directions ended and neither end reported a failure.
    Clean,
    /// 1: anything else: a config or key file, stdin or stdout failing, an
    /// interrupt, the stream failing at the peer's endpoint (`io_error`).
    Failed,
    /// 2: a bad command line, or no control socket named.
    Usage,
    /// 3: the peer's `--allow-dial` does not list the endpoint
    /// (`not_allowed`).
    NotAllowed,
    /// 4: the peer could not reach the endpoint (`dial_failed`,
    /// `dial_timeout`, `bad_spec`).
    DialFailed,
    /// 5: no tunnel: none came up within `forward.session_wait_ms`, the
    /// daemon is not the main session, or a one-off session could not be
    /// set up.
    NoTunnel,
    /// 6: the tunnel went down, or the peer or the daemon stopped, while
    /// the stream was open.
    TunnelDown,
    /// 7: the control socket is missing, refuses connections (no daemon) or
    /// denies this user.
    NoControl,
    /// 8: the daemon's answer was not the control protocol, or it said the
    /// request was bad.
    Protocol,
    /// 9: the peer's build predates stdio streams (`old_peer`).
    OldPeer,
}

impl Exit {
    pub fn code(self) -> i32 {
        match self {
            Exit::Clean => 0,
            Exit::Failed => 1,
            Exit::Usage => 2,
            Exit::NotAllowed => 3,
            Exit::DialFailed => 4,
            Exit::NoTunnel => 5,
            Exit::TunnelDown => 6,
            Exit::NoControl => 7,
            Exit::Protocol => 8,
            Exit::OldPeer => 9,
        }
    }

    /// The code for a stream that ended with cause `name`.
    pub fn of_cause(name: &str) -> Exit {
        match name {
            "not_allowed" => Exit::NotAllowed,
            "dial_failed" | "dial_timeout" | "bad_spec" => Exit::DialFailed,
            control::NO_SESSION => Exit::NoTunnel,
            "tunnel_down" | "shutdown" => Exit::TunnelDown,
            control::BAD_REQUEST => Exit::Protocol,
            control::OLD_PEER => Exit::OldPeer,
            _ => Exit::Failed,
        }
    }
}

/// The exit codes, for `--help`.
pub const EXIT_CODES: &str = "\
Exit codes:
  0  both directions ended and neither end reported a failure (as over TCP,
     not proof that the peer's endpoint read the last bytes)
  1  other failure: config or key file, stdin/stdout, interrupted, or the
     stream failed at the peer's endpoint (io_error)
  2  bad command line, or no control socket named
  3  not_allowed: the peer's --allow-dial does not list the endpoint
  4  dial_failed / dial_timeout: the peer could not reach the endpoint
  5  no tunnel: none came up within forward.session_wait_ms, this daemon is
     not the main session, or the one-off session could not be set up
  6  the tunnel went down, or the peer or the daemon stopped, mid-stream
  7  control socket missing, refusing connections, or permission denied
  8  control protocol error
  9  old_peer: the peer's build predates stdio streams (it may dial what its
     --allow-dial does not list, and cannot say why it refused); upgrade it
stderr names the cause.";

/// Exits the process with `exit`'s code. A pending read of stdin is never
/// waited for.
pub fn exit(exit: Exit) -> ! {
    std::process::exit(exit.code())
}

fn say(who: &str, what: impl std::fmt::Display) {
    eprintln!("culvert {who}: {what}");
}

/// `culvert stdio`: one stream through the control socket.
pub async fn run(args: StdioArgs) -> Exit {
    let path = match control_socket(&args) {
        Ok(Ok(path)) => path,
        Ok(Err(e)) => {
            say("stdio", format!("{e:#}"));
            return Exit::Usage;
        }
        Err(e) => {
            say("stdio", format!("{e:#}"));
            return Exit::Failed;
        }
    };
    let Some(stdout) = Stdout::take() else {
        say("stdio", "stdout is closed");
        return Exit::Failed;
    };
    let conn = match UnixStream::connect(&path).await {
        Ok(conn) => conn,
        Err(e) => {
            say("stdio", format!("control socket {}: {e}", path.display()));
            return Exit::NoControl;
        }
    };
    let (rd, mut wr) = conn.into_split();
    let mut line = serde_json::to_vec(&Request {
        dial: args.dial.to_spec(),
    })
    .expect("a request serializes");
    line.push(b'\n');
    if let Err(e) = wr.write_all(&line).await {
        say("stdio", format!("control socket {}: {e}", path.display()));
        return Exit::NoControl;
    }
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut wr).await;
        let _ = wr.shutdown().await;
    });
    answer(BufReader::new(rd), stdout).await
}

/// The control socket `args` name: `Ok(Err)` when none is named, `Err` when
/// the config file does not load.
fn control_socket(args: &StdioArgs) -> Result<Result<PathBuf>> {
    if let Some(path) = &args.socket {
        return Ok(Ok(path.clone()));
    }
    let socket = Config::load(args.config.as_deref())?.control.socket;
    Ok(if socket.is_empty() {
        Err(anyhow::anyhow!(
            "no control socket: pass --socket, or --config with control.socket set"
        ))
    } else {
        Ok(PathBuf::from(socket))
    })
}

/// Writes the daemon's [`control::DATA`] frames to stdout, closes stdout at
/// its [`control::EOF`], and returns what its [`control::END`] says.
async fn answer(mut rd: impl AsyncRead + Unpin, mut out: Stdout) -> Exit {
    let mut buf = Vec::new();
    loop {
        let mut head = [0u8; 5];
        if let Err(e) = rd.read_exact(&mut head).await {
            say(
                "stdio",
                format!(
                    "the daemon ended the stream without saying how ({e}); it may have stopped"
                ),
            );
            return Exit::TunnelDown;
        }
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        match head[0] {
            control::DATA => {
                buf.resize(len, 0);
                if let Err(e) = rd.read_exact(&mut buf).await {
                    say(
                        "stdio",
                        format!("the daemon ended the stream inside a frame ({e})"),
                    );
                    return Exit::TunnelDown;
                }
                if let Err(e) = out.write_all(&buf).await {
                    say("stdio", format!("stdout: {e}"));
                    return Exit::Failed;
                }
                if let Err(e) = out.flush().await {
                    say("stdio", format!("stdout: {e}"));
                    return Exit::Failed;
                }
            }
            control::EOF => {
                if let Err(e) = out.shutdown().await {
                    say("stdio", format!("stdout: {e}"));
                    return Exit::Failed;
                }
            }
            control::END if len <= control::MAX_END_BYTES => {
                buf.resize(len, 0);
                let end = match rd.read_exact(&mut buf).await {
                    Ok(_) => serde_json::from_slice::<End>(&buf),
                    Err(e) => {
                        say(
                            "stdio",
                            format!("the daemon ended the stream inside a frame ({e})"),
                        );
                        return Exit::TunnelDown;
                    }
                };
                let _ = out.shutdown().await;
                return match end {
                    Ok(End { cause: None, .. }) => Exit::Clean,
                    Ok(End {
                        cause: Some(cause),
                        reason,
                    }) => {
                        say("stdio", format!("{cause}: {}", reason.unwrap_or_default()));
                        Exit::of_cause(&cause)
                    }
                    Err(e) => {
                        say(
                            "stdio",
                            format!("the daemon's end of stream does not parse: {e}"),
                        );
                        Exit::Protocol
                    }
                };
            }
            tag => {
                say(
                    "stdio",
                    format!(
                        "the daemon sent a frame this build does not know (tag {tag}, {len} bytes)"
                    ),
                );
                return Exit::Protocol;
            }
        }
    }
}

/// `culvert connect --stdio`: one stream to `dial` over a side session of
/// its own, ended with a `Bye` once both directions have.
pub async fn one_off(args: ConnectArgs, dial: Endpoint, shutdown: Shutdown) -> Exit {
    let mut cfg = match connect::session_config(&args) {
        Ok(cfg) => cfg,
        Err(e) => {
            say("connect", format!("{e:#}"));
            return Exit::Failed;
        }
    };
    cfg.role = SessionRole::Side;
    cfg.shutdown = shutdown;
    let Some(stdout) = Stdout::take() else {
        say("connect", "stdout is closed");
        return Exit::Failed;
    };
    let otlp = cfg.tuning.events.otlp.clone();
    let events = cfg.events.clone();
    let stdio = tokio::io::join(tokio::io::stdin(), stdout);
    events
        .exporting(&otlp, carry_once(&args, &dial, &cfg, stdio))
        .await
}

async fn carry_once(
    args: &ConnectArgs,
    dial: &Endpoint,
    cfg: &SessionConfig,
    mut stdio: impl forward::Socket,
) -> Exit {
    let (session, _) = match connect::open_session(&args.url, args.transport, cfg).await {
        Ok(Some(opened)) => opened,
        Ok(None) => {
            say("connect", "interrupted before the tunnel came up");
            return Exit::Failed;
        }
        Err(e) if e.downcast_ref::<session::OldServer>().is_some() => {
            say("connect", format!("{}: {e:#}", control::OLD_PEER));
            return Exit::OldPeer;
        }
        Err(e) => {
            say("connect", format!("no tunnel: {e:#}"));
            return Exit::NoTunnel;
        }
    };
    let scope = session.scope().clone();
    let at = Endpoints {
        listen: Some(control::LISTEN_LABEL.to_string()),
        dial: dial.to_spec(),
    };
    let relaying = forward::carry_on(
        session.mux.clone(),
        &scope,
        &at,
        &mut stdio,
        &cfg.tuning.forward,
    );
    tokio::pin!(relaying);
    let mut relayed = None;
    let mut interrupted = false;
    let res = session::forward(&session, cfg, SessionRole::Side, async {
        tokio::select! {
            r = &mut relaying => relayed = Some(r),
            () = cfg.shutdown.begun() => interrupted = true,
        }
    })
    .await;
    let relayed = match relayed {
        None if !interrupted => Some(relaying.await),
        relayed => relayed,
    };
    let exit = match &relayed {
        Some(relayed) => report(relayed),
        None => {
            say("connect", "interrupted");
            Exit::Failed
        }
    };
    let mux = session.mux.clone();
    let said = (!mux.is_down()).then(|| {
        let bye = match interrupted {
            true => Bye {
                cause: ProtoCause::Shutdown,
                reason: "the client is shutting down".into(),
            },
            false => Bye {
                cause: ProtoCause::Done,
                reason: "the client's stdio stream ended".into(),
            },
        };
        mux.finish(Some(bye.clone()));
        bye
    });
    if said.is_some() {
        let _ = tokio::time::timeout(ms(cfg.tuning.session.shutdown_flush_ms), mux.flushed()).await;
    }
    drop(mux);
    let res = if said.is_some() { Ok(()) } else { res };
    let _ = session::end(session, res, said);
    exit
}

fn report(relayed: &Relayed) -> Exit {
    match &relayed.failed {
        None => Exit::Clean,
        Some((cause, reason)) => {
            say("connect", format!("{cause}: {reason}"));
            Exit::of_cause(cause.as_str())
        }
    }
}

/// This process's stdout, owned, so that its shutdown closes it and the
/// reader sees EOF while stdin still flows.
pub struct Stdout(Option<tokio::fs::File>);

impl Stdout {
    /// `None` if stdout is not open.
    fn take() -> Option<Stdout> {
        let stdout = io::stdout();
        drop(stdout.as_fd().try_clone_to_owned().ok()?);
        // SAFETY: fd 1 is open (it was just duplicated) and from here on only
        // this value uses it: while stdout carries a stream, logs and events
        // go to stderr.
        let fd = unsafe { OwnedFd::from_raw_fd(1) };
        Some(Stdout(Some(tokio::fs::File::from_std(
            std::fs::File::from(fd),
        ))))
    }

    fn closed() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "stdout is closed")
    }
}

impl AsyncWrite for Stdout {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.0.as_mut() {
            Some(file) => Pin::new(file).poll_write(cx, buf),
            None => Poll::Ready(Err(Stdout::closed())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.0.as_mut() {
            Some(file) => Pin::new(file).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(file) = self.0.as_mut() {
            std::task::ready!(Pin::new(file).poll_flush(cx))?;
            self.0 = None;
        }
        Poll::Ready(Ok(()))
    }
}
