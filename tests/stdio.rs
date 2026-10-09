//! `culvert stdio` through the control socket of a running serve or connect,
//! and the one-off `culvert connect --stdio`: the binary on real pipes,
//! against the real stack in this process.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use culvert::config::{Config, ControlConfig, MuxConfig};
use culvert::control::{self, ControlSocket, End, Request};
use culvert::events::{Event, Kind as EventKind, Scope, Side};
use culvert::faultproxy::FaultProxy;
use culvert::forward::Refusals;
use culvert::hello::SessionRole;
use culvert::mux::{Mux, Peer};
use culvert::secure::SecureChannel;
use culvert::session::SessionConfig;
use culvert::transport::mem;

mod stack;
use stack::*;

const LONG: Duration = Duration::from_secs(30);

/// Serves a control socket at `path` for `cfg`'s process, as `serve` and
/// `connect` do.
fn control_at(cfg: &SessionConfig, path: &Path) -> JoinHandle<()> {
    let socket = ControlSocket::bind(&ControlConfig {
        socket: path.display().to_string(),
        ..cfg.tuning.control.clone()
    })
    .unwrap();
    let cfg = cfg.clone();
    tokio::spawn(async move { match control::run(socket, &cfg).await {} })
}

fn culvert() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_culvert"));
    cmd.kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn stdio_cmd(socket: &Path, target: &str) -> Command {
    let mut cmd = culvert();
    cmd.arg("stdio").arg("--socket").arg(socket).arg(target);
    cmd
}

fn peer(path: &Path) -> String {
    format!("peer:unix:{}", path.display())
}

/// How a child ended: its exit code, its stdout, its stderr.
struct Ran {
    code: Option<i32>,
    out: Vec<u8>,
    err: String,
}

/// Feeds `input` to the child's stdin and closes it, reading stdout as it
/// goes, until the child exits.
async fn feed(mut child: Child, input: Vec<u8>) -> Ran {
    let mut stdin = child.stdin.take().unwrap();
    let writer = tokio::spawn(async move {
        let _ = stdin.write_all(&input).await;
    });
    let out = timeout(LONG, child.wait_with_output())
        .await
        .expect("the child did not exit")
        .unwrap();
    writer.abort();
    Ran {
        code: out.status.code(),
        out: out.stdout,
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn run(cmd: &mut Command, input: &[u8]) -> Ran {
    feed(cmd.spawn().unwrap(), input.to_vec()).await
}

/// `n` bytes that differ from one position to the next.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// Reads each connection to its EOF, then writes how many bytes that was
/// and closes.
fn count_server(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let _ = sock.read_to_end(&mut got).await;
                let _ = sock.write_all(got.len().to_string().as_bytes()).await;
            });
        }
    });
}

/// Writes `greeting` to each connection and shuts its write half, then
/// reads to EOF and reports what it read.
fn greeting_server(path: &Path, greeting: &'static [u8]) -> mpsc::UnboundedReceiver<Vec<u8>> {
    let listener = UnixListener::bind(path).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                sock.write_all(greeting).await.unwrap();
                sock.shutdown().await.unwrap();
                let mut got = Vec::new();
                let _ = sock.read_to_end(&mut got).await;
                let _ = tx.send(got);
            });
        }
    });
    rx
}

async fn next_event(
    events: &mut mpsc::UnboundedReceiver<Event>,
    what: impl Fn(&Event) -> bool,
) -> Event {
    timeout(BOUND, async {
        loop {
            let e = events.recv().await.expect("events ended");
            if what(&e) {
                return e;
            }
        }
    })
    .await
    .expect("no such event")
}

/// A server and a main client on `kind`, each with a control socket and an
/// echo endpoint the other may dial.
struct Pair {
    fx: Fixture,
    server_cfg: SessionConfig,
    client_cfg: SessionConfig,
    /// The server's control socket and the client-side echo it reaches.
    server_ctl: PathBuf,
    client_echo: PathBuf,
    /// The client's control socket and the server-side echo it reaches.
    client_ctl: PathBuf,
    server_echo: PathBuf,
    _tasks: Vec<JoinHandle<()>>,
    _client: JoinHandle<anyhow::Result<()>>,
}

async fn pair(name: &str, kind: Kind, tuning: Config) -> Pair {
    let fx = Fixture::new(name);
    let (server_echo, client_echo) = (fx.path("se.sock"), fx.path("ce.sock"));
    let (server_ctl, client_ctl) = (fx.path("s.ctl"), fx.path("c.ctl"));
    echo_server(&server_echo);
    echo_server(&client_echo);
    let mut server_cfg = fx.server_cfg(vec![], &[&server_echo]);
    server_cfg.tuning = tuning.clone();
    let mut client_cfg = fx.client_cfg(vec![], &[&client_echo]);
    client_cfg.tuning = tuning;
    let tasks = vec![
        control_at(&server_cfg, &server_ctl),
        control_at(&client_cfg, &client_ctl),
    ];
    let server = spawn_server(server_cfg.clone()).await;
    let client = spawn_client(format!("http://{server}"), kind, client_cfg.clone());
    Pair {
        fx,
        server_cfg,
        client_cfg,
        server_ctl,
        client_echo,
        client_ctl,
        server_echo,
        _tasks: tasks,
        _client: client,
    }
}

// ---------------------------------------------------------------------------
// culvert stdio
// ---------------------------------------------------------------------------

/// A stream from either end's control socket reaches the other end's
/// endpoint and carries 3 MB (more than a window) each way byte for byte.
#[tokio::test]
async fn stdio_round_trips_through_a_running_serve_and_a_running_connect() {
    for (name, kind) in [("rt-ws", Kind::Ws), ("rt-sse", Kind::Sse)] {
        let p = pair(name, kind, Config::default()).await;
        let data = pattern(3 << 20);
        for (ctl, echo) in [
            (&p.server_ctl, &p.client_echo),
            (&p.client_ctl, &p.server_echo),
        ] {
            let ran = run(&mut stdio_cmd(ctl, &peer(echo)), &data).await;
            assert_eq!(ran.code, Some(0), "{name} {}: {}", ctl.display(), ran.err);
            assert!(
                ran.out == data,
                "{name}: {} bytes came back altered",
                ran.out.len()
            );
            assert!(ran.err.is_empty(), "{name}: {}", ran.err);
        }
    }
}

/// Many requests at once each get their own stream.
#[tokio::test]
async fn stdio_streams_run_side_by_side() {
    let p = pair("many", Kind::Ws, Config::default()).await;
    let runs: Vec<_> = (0..8)
        .map(|i| {
            let child = stdio_cmd(&p.client_ctl, &peer(&p.server_echo))
                .spawn()
                .unwrap();
            tokio::spawn(feed(child, pattern(100_000 + i)))
        })
        .collect();
    for (i, ran) in futures::future::join_all(runs)
        .await
        .into_iter()
        .enumerate()
    {
        let ran = ran.unwrap();
        assert_eq!(ran.code, Some(0), "{}", ran.err);
        assert!(ran.out == pattern(100_000 + i));
    }
}

/// stdin's EOF reaches the peer's endpoint as EOF, which can still answer.
#[tokio::test]
async fn stdin_eof_half_closes_toward_the_peer() {
    let fx = Fixture::new("half-in");
    let counter = fx.path("count.sock");
    count_server(&counter);
    let server_cfg = fx.server_cfg(vec![], &[&counter]);
    let client_cfg = fx.client_cfg(vec![], &[]);
    let ctl = fx.path("c.ctl");
    let _control = control_at(&client_cfg, &ctl);
    let server = spawn_server(server_cfg).await;
    let _client = spawn_client(format!("http://{server}"), Kind::Ws, client_cfg);
    let ran = run(&mut stdio_cmd(&ctl, &peer(&counter)), &pattern(300_000)).await;
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(String::from_utf8_lossy(&ran.out), "300000");
}

/// The peer's EOF closes stdout while stdin still flows to it.
#[tokio::test]
async fn peer_eof_closes_stdout_while_stdin_flows() {
    let fx = Fixture::new("half-out");
    let greeter = fx.path("greet.sock");
    let mut read = greeting_server(&greeter, b"hello, then EOF");
    let server_cfg = fx.server_cfg(vec![], &[&greeter]);
    let client_cfg = fx.client_cfg(vec![], &[]);
    let ctl = fx.path("c.ctl");
    let _control = control_at(&client_cfg, &ctl);
    let server = spawn_server(server_cfg).await;
    let _client = spawn_client(format!("http://{server}"), Kind::Ws, client_cfg);

    let mut child = stdio_cmd(&ctl, &peer(&greeter)).spawn().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut got = Vec::new();
    timeout(BOUND, stdout.read_to_end(&mut got))
        .await
        .expect("stdout not closed at the peer's EOF")
        .unwrap();
    assert_eq!(got, b"hello, then EOF");
    assert!(
        child.try_wait().unwrap().is_none(),
        "exited at stdout's EOF"
    );

    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"still going").await.unwrap();
    drop(stdin);
    let status = timeout(BOUND, child.wait()).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(0));
    let read = timeout(BOUND, read.recv()).await.unwrap().unwrap();
    assert_eq!(read, b"still going");
}

/// The peer's `--allow-dial` decides: a target it does not list fails with
/// the policy error and exit 3, in both directions.
#[tokio::test]
async fn a_disallowed_target_fails_with_the_policy_error() {
    let p = pair("deny", Kind::Ws, Config::default()).await;
    for ctl in [&p.server_ctl, &p.client_ctl] {
        let ran = run(
            &mut stdio_cmd(ctl, "peer:unix:/var/run/docker.sock"),
            b"GET /",
        )
        .await;
        assert_eq!(ran.code, Some(3), "{}", ran.err);
        assert!(ran.out.is_empty());
        assert_eq!(
            ran.err.trim(),
            "culvert stdio: not_allowed: not in --allow-dial"
        );
    }
}

/// An allowed target the peer cannot reach exits 4, naming the dial error.
#[tokio::test]
async fn an_unreachable_target_exits_with_dial_failed() {
    let fx = Fixture::new("dialfail");
    let missing = fx.path("missing.sock");
    let server_cfg = fx.server_cfg(vec![], &[&missing]);
    let client_cfg = fx.client_cfg(vec![], &[]);
    let ctl = fx.path("c.ctl");
    let _control = control_at(&client_cfg, &ctl);
    let server = spawn_server(server_cfg).await;
    let _client = spawn_client(format!("http://{server}"), Kind::Ws, client_cfg);
    let ran = run(&mut stdio_cmd(&ctl, &peer(&missing)), b"x").await;
    assert_eq!(ran.code, Some(4), "{}", ran.err);
    assert!(
        ran.err.starts_with("culvert stdio: dial_failed: "),
        "{}",
        ran.err
    );
    assert!(ran.err.contains("missing.sock"), "{}", ran.err);
}

/// With no session up, a request waits `forward.session_wait_ms` and exits
/// 5.
#[tokio::test]
async fn no_session_within_the_wait_exits_5() {
    let fx = Fixture::new("nosession");
    let mut cfg = fx.client_cfg(vec![], &[]);
    cfg.tuning.forward.session_wait_ms = 300;
    let ctl = fx.path("c.ctl");
    let _control = control_at(&cfg, &ctl);
    let started = Instant::now();
    let ran = run(&mut stdio_cmd(&ctl, "peer:unix:/x.sock"), b"x").await;
    assert_eq!(ran.code, Some(5), "{}", ran.err);
    assert!(ran.err.contains("no_session"), "{}", ran.err);
    assert!(started.elapsed() >= Duration::from_millis(300));
}

/// The frames of a whole control-socket answer.
fn frames(mut answer: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !answer.is_empty() {
        let len = u32::from_be_bytes(answer[1..5].try_into().unwrap()) as usize;
        out.push((answer[0], answer[5..5 + len].to_vec()));
        answer = &answer[5 + len..];
    }
    out
}

/// A request made before the session is up waits for it.
#[tokio::test]
async fn a_request_waits_for_the_session() {
    let fx = Fixture::new("wait");
    let echo = fx.path("e.sock");
    echo_server(&echo);
    let server_cfg = fx.server_cfg(vec![], &[&echo]);
    let client_cfg = fx.client_cfg(vec![], &[]);
    let ctl = fx.path("c.ctl");
    let _control = control_at(&client_cfg, &ctl);
    let mut conn = UnixStream::connect(&ctl).await.unwrap();
    let mut request = serde_json::to_vec(&Request {
        dial: format!("unix:{}", echo.display()),
    })
    .unwrap();
    request.extend_from_slice(b"\nearly");
    conn.write_all(&request).await.unwrap();
    conn.shutdown().await.unwrap();
    let mut byte = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(200), conn.read(&mut byte))
            .await
            .is_err(),
        "answered with no session up"
    );

    let server = spawn_server(server_cfg).await;
    let _client = spawn_client(format!("http://{server}"), Kind::Ws, client_cfg);
    let mut answer = Vec::new();
    timeout(BOUND, conn.read_to_end(&mut answer))
        .await
        .expect("no answer once the session came up")
        .unwrap();
    let end = serde_json::to_vec(&End::default()).unwrap();
    assert_eq!(
        frames(&answer),
        [
            (control::DATA, b"early".to_vec()),
            (control::EOF, vec![]),
            (control::END, end),
        ]
    );
}

/// Leaves a socket file at `path` that nothing listens on. A child another
/// test forks before it execs holds a copy of the listener for a moment, so
/// this waits until a connect is refused.
async fn stale_socket(path: &Path) {
    drop(std::os::unix::net::UnixListener::bind(path).unwrap());
    let deadline = Instant::now() + BOUND;
    while std::os::unix::net::UnixStream::connect(path).is_ok() {
        assert!(
            Instant::now() < deadline,
            "{} still accepts",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A missing control socket, or one nothing listens on, exits 7.
#[tokio::test]
async fn no_daemon_exits_7() {
    let fx = Fixture::new("nodaemon");
    let ctl = fx.path("c.ctl");
    let ran = run(&mut stdio_cmd(&ctl, "peer:unix:/x.sock"), b"").await;
    assert_eq!(ran.code, Some(7), "{}", ran.err);
    assert!(ran.err.contains("No such file"), "{}", ran.err);

    stale_socket(&ctl).await;
    let ran = run(&mut stdio_cmd(&ctl, "peer:unix:/x.sock"), b"").await;
    assert_eq!(ran.code, Some(7), "{}", ran.err);
    assert!(ran.err.contains("Connection refused"), "{}", ran.err);
}

/// No control socket named exits 2, as does a target without `peer:`.
#[tokio::test]
async fn usage_errors_exit_2() {
    let ran = run(culvert().args(["stdio", "peer:unix:/x.sock"]), b"").await;
    assert_eq!(ran.code, Some(2), "{}", ran.err);
    assert!(ran.err.contains("no control socket"), "{}", ran.err);
    let ran = run(
        culvert().args(["stdio", "--socket", "/x", "unix:/x.sock"]),
        b"",
    )
    .await;
    assert_eq!(ran.code, Some(2), "{}", ran.err);
    assert!(ran.err.contains("must start with 'peer:'"), "{}", ran.err);
}

/// `--config` names the control socket through `control.socket`.
#[tokio::test]
async fn the_config_file_names_the_control_socket() {
    let p = pair("cfgfile", Kind::Ws, Config::default()).await;
    let file = p.fx.path("c.toml");
    std::fs::write(
        &file,
        format!("[control]\nsocket = \"{}\"\n", p.client_ctl.display()),
    )
    .unwrap();
    let ran = run(
        culvert()
            .args(["stdio", "--config"])
            .arg(&file)
            .arg(peer(&p.server_echo)),
        b"via the config",
    )
    .await;
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(ran.out, b"via the config");
}

/// `culvert stdio` keeps stdout for the stream: what its config file warns
/// about goes to stderr.
#[tokio::test]
async fn culvert_stdio_logs_to_stderr() {
    let p = pair("stdiologs", Kind::Ws, Config::default()).await;
    let file = p.fx.path("c.toml");
    std::fs::write(
        &file,
        format!(
            "[control]\nsocket = \"{}\"\n[mux]\nkeepalive_interval_ms = 200\ndead_peer_timeout_ms = 1000\n",
            p.client_ctl.display()
        ),
    )
    .unwrap();
    let ran = run(
        culvert()
            .args(["stdio", "--config"])
            .arg(&file)
            .arg(peer(&p.server_echo)),
        b"only the stream",
    )
    .await;
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(ran.out, b"only the stream");
    assert!(ran.err.contains("WARN"), "{}", ran.err);
}

/// A daemon answering outside the protocol exits 8.
#[tokio::test]
async fn a_malformed_answer_exits_8() {
    let fx = Fixture::new("badframe");
    let ctl = fx.path("c.ctl");
    let listener = UnixListener::bind(&ctl).unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        conn.write_all(&control::frame(9, b"?")).await.unwrap();
        tokio::time::sleep(LONG).await;
    });
    let ran = run(&mut stdio_cmd(&ctl, "peer:unix:/x.sock"), b"").await;
    assert_eq!(ran.code, Some(8), "{}", ran.err);
    assert!(ran.err.contains("tag 9"), "{}", ran.err);
}

/// The daemon answers a malformed or missing request with `bad_request`.
#[tokio::test]
async fn a_bad_request_is_answered_with_bad_request() {
    let fx = Fixture::new("badreq");
    let mut cfg = fx.client_cfg(vec![], &[]);
    cfg.tuning.control.request_timeout_ms = 200;
    let ctl = fx.path("c.ctl");
    let _control = control_at(&cfg, &ctl);
    for request in [&b"not json\n"[..], b"{\"dial\":\"docker.sock\"}\n", b""] {
        let mut conn = UnixStream::connect(&ctl).await.unwrap();
        conn.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        timeout(BOUND, conn.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer[0], control::END, "{answer:?}");
        let end: End = serde_json::from_slice(&answer[5..]).unwrap();
        assert_eq!(end.cause.as_deref(), Some(control::BAD_REQUEST), "{end:?}");
    }
}

/// A request line longer than `control::MAX_REQUEST_BYTES` is answered with
/// `bad_request` at once, not buffered until the request timeout.
#[tokio::test]
async fn an_overlong_request_is_cut_off() {
    let fx = Fixture::new("longreq");
    let mut cfg = fx.client_cfg(vec![], &[]);
    cfg.tuning.control.request_timeout_ms = 60_000;
    let ctl = fx.path("c.ctl");
    let _control = control_at(&cfg, &ctl);
    let mut conn = UnixStream::connect(&ctl).await.unwrap();
    conn.write_all(&vec![b'a'; control::MAX_REQUEST_BYTES + 1000])
        .await
        .unwrap();
    let mut answer = Vec::new();
    timeout(BOUND, conn.read_to_end(&mut answer))
        .await
        .expect("an overlong request was still being read")
        .unwrap();
    let frames = frames(&answer);
    assert_eq!(frames.len(), 1, "{frames:?}");
    assert_eq!(frames[0].0, control::END);
    let end: End = serde_json::from_slice(&frames[0].1).unwrap();
    assert_eq!(end.cause.as_deref(), Some(control::BAD_REQUEST), "{end:?}");
    drop(conn);
}

/// Both ends of a session over memory, neither saying anything about
/// itself in its handshake, as builds before versioning do.
async fn unversioned_pair(fx: &Fixture) -> (std::sync::Arc<Mux>, Mux) {
    let (a, b) = mem::duplex();
    let (ours, theirs) = tokio::join!(
        SecureChannel::initiator(Box::new(a), &fx.client.private, &fx.server.public, &[]),
        SecureChannel::responder(Box::new(b), &fx.server.private, &fx.client.public, &[]),
    );
    let peer = Peer::like(&MuxConfig::DEFAULT);
    (
        std::sync::Arc::new(Mux::start(ours.unwrap(), true, MuxConfig::DEFAULT, peer)),
        Mux::start(theirs.unwrap(), false, MuxConfig::DEFAULT, peer),
    )
}

/// A session whose peer predates stdio streams, which may dial what its
/// `--allow-dial` does not list and cannot say why it refused a stream,
/// carries none: the request ends `old_peer`, exit 9, and no stream opens.
#[tokio::test]
async fn a_peer_that_predates_stdio_streams_carries_none() {
    let fx = Fixture::new("oldpeer");
    let cfg = fx.client_cfg(vec![], &[]);
    let ctl = fx.path("c.ctl");
    let _control = control_at(&cfg, &ctl);
    let (ours, theirs) = unversioned_pair(&fx).await;
    let scope = Scope::new(&cfg.events, Side::Client);
    let _published = cfg.listeners.publish(&ours, &scope, Refusals(false));
    let ran = run(&mut stdio_cmd(&ctl, "peer:unix:/x.sock"), b"x").await;
    assert_eq!(ran.code, Some(9), "{}", ran.err);
    assert!(
        ran.err.starts_with("culvert stdio: old_peer: "),
        "{}",
        ran.err
    );
    assert!(ran.out.is_empty());
    let _marker = ours.open("marker").await;
    let (first, _) = timeout(BOUND, theirs.accept()).await.unwrap().unwrap();
    assert_eq!(first, "marker", "a stream went to the old peer");
}

/// The daemon's stream events name the listener `stdio`.
#[tokio::test]
async fn stdio_streams_emit_stream_events_labelled_stdio() {
    let p = pair("events", Kind::Ws, Config::default()).await;
    let mut events = p.server_cfg.events.subscribe();
    let ran = run(&mut stdio_cmd(&p.server_ctl, &peer(&p.client_echo)), b"ev").await;
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    let dial = format!("unix:{}", p.client_echo.display());
    let open = next_event(&mut events, |e| e.event == EventKind::StreamOpen).await;
    assert_eq!(open.listen.as_deref(), Some("stdio"));
    assert_eq!(open.forward.as_deref(), Some(dial.as_str()));
    assert_eq!(open.role, Some(SessionRole::Main));
    let closed = next_event(&mut events, |e| e.event == EventKind::StreamClosed).await;
    assert_eq!(closed.listen.as_deref(), Some("stdio"));
    assert_eq!((closed.bytes_out, closed.bytes_in), (Some(2), Some(2)));
    assert_eq!(closed.cause, None);
}

/// A caller sees EOF and exit 6 at once when a ws link is reset under its
/// stream, and within the dead-peer bound when the link goes silent.
#[tokio::test]
async fn a_caller_sees_eof_promptly_when_the_session_goes_down() {
    for freeze in [false, true] {
        let fx = Fixture::new(if freeze { "down-freeze" } else { "down-reset" });
        let echo = fx.path("e.sock");
        echo_server(&echo);
        let mut server_cfg = fx.server_cfg(vec![], &[&echo]);
        let mut client_cfg = fx.client_cfg(vec![], &[]);
        let fast = MuxConfig {
            keepalive_interval_ms: 200,
            dead_peer_timeout_ms: 1_000,
            ..MuxConfig::DEFAULT
        };
        server_cfg.tuning.mux = fast;
        client_cfg.tuning.mux = fast;
        let ctl = fx.path("c.ctl");
        let _control = control_at(&client_cfg, &ctl);
        let server = spawn_server(server_cfg).await;
        let proxy = FaultProxy::start(server).await.unwrap();
        let _client = spawn_client(proxy.url(), Kind::Ws, client_cfg);

        let mut child = stdio_cmd(&ctl, &peer(&echo)).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        stdin.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        timeout(BOUND, stdout.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"ping");

        let downed = Instant::now();
        if freeze {
            proxy.freeze();
        } else {
            proxy.reset();
        }
        let mut rest = Vec::new();
        timeout(BOUND, stdout.read_to_end(&mut rest))
            .await
            .expect("stdout still open after the drop")
            .unwrap();
        let status = timeout(BOUND, child.wait()).await.unwrap().unwrap();
        let took = downed.elapsed();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .await
            .unwrap();
        assert_eq!(status.code(), Some(6), "{err}");
        assert!(err.contains("tunnel_down"), "{err}");
        let bound = match freeze {
            false => Duration::from_millis(500),
            true => Duration::from_millis(2_000),
        };
        assert!(took < bound, "freeze={freeze}: EOF after {took:?}");
        drop(stdin);
    }
}

// ---------------------------------------------------------------------------
// The control socket's file
// ---------------------------------------------------------------------------

/// A supplementary group of this process other than its own, if it has one.
fn other_group() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let own = std::fs::metadata("/proc/self").unwrap().gid();
    status
        .lines()
        .find_map(|l| l.strip_prefix("Groups:"))?
        .split_whitespace()
        .filter_map(|g| g.parse::<u32>().ok())
        .find(|g| *g != own)
}

/// The control socket is 0770 and has the configured group, so only its
/// owner and that group reach it; a caller its mode leaves out is refused
/// and exits 7.
#[tokio::test]
async fn the_control_socket_is_0770_with_the_configured_group() {
    let fx = Fixture::new("perm");
    let Some(gid) = other_group() else {
        panic!("this test needs a process with a supplementary group");
    };
    let ctl = fx.path("c.ctl");
    let socket = ControlSocket::bind(&ControlConfig {
        socket: ctl.display().to_string(),
        group: gid.to_string(),
        ..ControlConfig::DEFAULT
    })
    .unwrap()
    .unwrap();
    let meta = std::fs::metadata(&ctl).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o770);
    assert_eq!(meta.gid(), gid);
    let leftovers: Vec<_> = std::fs::read_dir(&fx.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, [std::ffi::OsString::from("c.ctl")]);

    // This user stands in for another: a class the mode gives nothing.
    std::fs::set_permissions(&ctl, std::fs::Permissions::from_mode(0o070)).unwrap();
    let ran = run(&mut stdio_cmd(&ctl, "peer:unix:/x.sock"), b"").await;
    assert_eq!(ran.code, Some(7), "{}", ran.err);
    assert!(ran.err.contains("Permission denied"), "{}", ran.err);
    drop(socket);
    assert!(!ctl.exists());
}

/// A group name resolves through /etc/group; an unknown one is an error.
#[tokio::test]
async fn the_group_is_named_or_numbered() {
    let fx = Fixture::new("groupname");
    let own = std::fs::metadata("/proc/self").unwrap().gid();
    let name = std::fs::read_to_string("/etc/group")
        .unwrap()
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            (f.get(2)?.parse::<u32>().ok()? == own).then(|| f[0].to_string())
        })
        .expect("this process's group has a name");
    let ctl = fx.path("c.ctl");
    let cfg = |group: &str| ControlConfig {
        socket: ctl.display().to_string(),
        group: group.to_string(),
        ..ControlConfig::DEFAULT
    };
    let socket = ControlSocket::bind(&cfg(&name)).unwrap().unwrap();
    assert_eq!(std::fs::metadata(&ctl).unwrap().gid(), own);
    drop(socket);
    let err = ControlSocket::bind(&cfg("no-such-group-here"))
        .err()
        .expect("an unknown group binds");
    assert!(format!("{err:#}").contains("no group named"), "{err:#}");
    assert!(!ctl.exists());
}

/// A path holding a file, or a socket something listens on, is left alone;
/// a stale socket is replaced.
#[tokio::test]
async fn binding_never_takes_a_path_that_is_in_use() {
    let fx = Fixture::new("inuse");
    let ctl = fx.path("c.ctl");
    let cfg = ControlConfig {
        socket: ctl.display().to_string(),
        ..ControlConfig::DEFAULT
    };
    std::fs::write(&ctl, "a file").unwrap();
    let err = ControlSocket::bind(&cfg).err().expect("bound over a file");
    assert!(format!("{err:#}").contains("not a socket"), "{err:#}");
    assert_eq!(std::fs::read_to_string(&ctl).unwrap(), "a file");
    std::fs::remove_file(&ctl).unwrap();

    let live = ControlSocket::bind(&cfg).unwrap().unwrap();
    let err = ControlSocket::bind(&cfg)
        .err()
        .expect("bound over a live socket");
    assert!(format!("{err:#}").contains("another process"), "{err:#}");
    assert!(
        UnixStream::connect(&ctl).await.is_ok(),
        "the live one lost its path"
    );
    drop(live);

    stale_socket(&ctl).await;
    let stale = ControlSocket::bind(&cfg).unwrap().unwrap();
    assert!(UnixStream::connect(&ctl).await.is_ok());
    drop(stale);
}

/// The path is removed on close only while it is still the socket bound
/// there.
#[tokio::test]
async fn closing_removes_only_its_own_socket() {
    let fx = Fixture::new("own");
    let ctl = fx.path("c.ctl");
    let socket = ControlSocket::bind(&ControlConfig {
        socket: ctl.display().to_string(),
        ..ControlConfig::DEFAULT
    })
    .unwrap()
    .unwrap();
    std::fs::remove_file(&ctl).unwrap();
    let theirs = std::os::unix::net::UnixListener::bind(&ctl).unwrap();
    drop(socket);
    assert!(ctl.exists(), "closing removed another process's socket");
    drop(theirs);
}

/// When the shutdown begins the control socket closes and its path goes;
/// a stream already running goes on.
#[tokio::test]
async fn the_control_socket_closes_when_the_shutdown_begins() {
    let p = pair("shutdown", Kind::Ws, Config::default()).await;
    let mut child = stdio_cmd(&p.client_ctl, &peer(&p.server_echo))
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdin.write_all(b"before").await.unwrap();
    let mut got = [0u8; 6];
    timeout(BOUND, stdout.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();

    p.client_cfg.shutdown.begin();
    let deadline = Instant::now() + BOUND;
    while p.client_ctl.exists() {
        assert!(Instant::now() < deadline, "the control socket stayed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stdin.write_all(b"during").await.unwrap();
    timeout(BOUND, stdout.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"during");
    drop(stdin);
    let status = timeout(LONG, child.wait()).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(0));
}

// ---------------------------------------------------------------------------
// culvert connect --stdio
// ---------------------------------------------------------------------------

/// `--our-key` / `--peer-pub` files for the client.
fn client_keys(fx: &Fixture) -> Vec<String> {
    let our_key = fx.path("client.key");
    let peer_pub = fx.path("server.pub");
    std::fs::write(&our_key, STANDARD.encode(&fx.client.private)).unwrap();
    std::fs::write(&peer_pub, STANDARD.encode(&fx.server.public)).unwrap();
    vec![
        "--our-key".into(),
        our_key.display().to_string(),
        "--peer-pub".into(),
        peer_pub.display().to_string(),
    ]
}

fn one_off(fx: &Fixture, url: &str, kind: &str, target: &str) -> Command {
    let mut cmd = culvert();
    cmd.args(["connect", url, "--transport", kind, "--stdio", target])
        .args(client_keys(fx));
    cmd
}

fn json_events(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// With no culvert running beside it, `connect --stdio` carries one stream
/// each way, in a side session, and ends it with a clean Bye.
#[tokio::test]
async fn connect_stdio_needs_no_daemon() {
    for kind in ["ws", "sse"] {
        let fx = Fixture::new(&format!("oneoff-{kind}"));
        let echo = fx.path("e.sock");
        echo_server(&echo);
        let server_cfg = fx.server_cfg(vec![], &[&echo]);
        let mut events = server_cfg.events.subscribe();
        let server = spawn_server(server_cfg).await;
        let data = pattern(1 << 20);
        let ran = run(
            &mut one_off(&fx, &format!("http://{server}"), kind, &peer(&echo)),
            &data,
        )
        .await;
        assert_eq!(ran.code, Some(0), "{kind}: {}", ran.err);
        assert!(ran.out == data, "{kind}: the stream came back altered");

        let client = json_events(&ran.err);
        let opened = client
            .iter()
            .find(|e| e["event"] == "stream_open")
            .expect("no stream_open");
        assert_eq!(opened["listen"], "stdio");
        assert_eq!(opened["role"], "side");
        let down = client
            .iter()
            .find(|e| e["event"] == "session_down")
            .expect("no session_down");
        assert_eq!(down["cause"], "closed", "{down}");

        let up = next_event(&mut events, |e| e.event == EventKind::SessionUp).await;
        assert_eq!(up.role, Some(SessionRole::Side));
        let down = next_event(&mut events, |e| e.event == EventKind::SessionDown).await;
        assert_eq!(down.cause.map(|c| c.as_str()), Some("closed"), "{down:?}");
        assert_eq!(
            down.reason.as_deref(),
            Some("the client's stdio stream ended")
        );
    }
}

/// A one-off beside a live main session leaves it alone: both stay up, and
/// the main session's forwarded connection goes on.
#[tokio::test]
async fn connect_stdio_leaves_a_live_main_session_alone() {
    let fx = Fixture::new("oneoff-main");
    let echo = fx.path("e.sock");
    let local = fx.path("local.sock");
    echo_server(&echo);
    let server_cfg = fx.server_cfg(vec![], &[&echo]);
    let mut events = server_cfg.events.subscribe();
    let server = spawn_server(server_cfg).await;
    let main = spawn_client(
        format!("http://{server}"),
        Kind::Ws,
        fx.client_cfg(vec![unix_forward(&local, &echo)], &[]),
    );
    let mut held = connect_unix(&local).await;
    assert_echo(&mut held, b"main, before").await;

    for _ in 0..3 {
        let ran = run(
            &mut one_off(&fx, &format!("http://{server}"), "ws", &peer(&echo)),
            b"one-off",
        )
        .await;
        assert_eq!(ran.code, Some(0), "{}", ran.err);
        assert_eq!(ran.out, b"one-off");
    }
    assert_echo(&mut held, b"main, after").await;
    assert!(!main.is_finished(), "the main client's session ended");
    while let Ok(e) = events.try_recv() {
        assert!(
            !(e.event == EventKind::SessionDown && e.role == Some(SessionRole::Main)),
            "the main session went down: {e:?}"
        );
    }
}

/// The one-off half-closes each way: stdin's EOF reaches the peer, and the
/// peer's EOF closes stdout while stdin still flows.
#[tokio::test]
async fn connect_stdio_half_closes_each_way() {
    let fx = Fixture::new("oneoff-half");
    let counter = fx.path("count.sock");
    let greeter = fx.path("greet.sock");
    count_server(&counter);
    let mut read = greeting_server(&greeter, b"greetings");
    let server = spawn_server(fx.server_cfg(vec![], &[&counter, &greeter])).await;
    let url = format!("http://{server}");

    let ran = run(
        &mut one_off(&fx, &url, "ws", &peer(&counter)),
        &pattern(200_000),
    )
    .await;
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(ran.out, b"200000");

    let mut child = one_off(&fx, &url, "ws", &peer(&greeter)).spawn().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut got = Vec::new();
    timeout(BOUND, stdout.read_to_end(&mut got))
        .await
        .expect("stdout not closed at the peer's EOF")
        .unwrap();
    assert_eq!(got, b"greetings");
    assert!(
        child.try_wait().unwrap().is_none(),
        "exited at stdout's EOF"
    );
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"after its EOF").await.unwrap();
    drop(stdin);
    let status = timeout(BOUND, child.wait()).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        timeout(BOUND, read.recv()).await.unwrap().unwrap(),
        b"after its EOF"
    );
}

/// A one-off whose session ends while the peer's last bytes still wait for
/// stdout hands every one of them on before it exits 6.
#[tokio::test]
async fn connect_stdio_hands_on_the_peers_last_bytes_when_the_session_ends() {
    let fx = Fixture::new("oneoff-tail");
    let talker = fx.path("talk.sock");
    // Within one receive window, so the server sends it all with no credit.
    let data = pattern(192 * 1024);
    let listener = UnixListener::bind(&talker).unwrap();
    let (wrote, written) = tokio::sync::oneshot::channel();
    let sent = data.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(&sent).await.unwrap();
        let _ = wrote.send(());
        // Held open: the session ends before the stream does.
        tokio::time::sleep(LONG).await;
        drop(sock);
    });
    let mut server_cfg = fx.server_cfg(vec![], &[&talker]);
    server_cfg.tuning.session.shutdown_drain_ms = 300;
    let mut events = server_cfg.events.subscribe();
    let shutdown = server_cfg.shutdown.clone();
    let server = spawn_server(server_cfg).await;
    let mut child = one_off(&fx, &format!("http://{server}"), "ws", &peer(&talker))
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    timeout(BOUND, written).await.unwrap().unwrap();
    // stdout is not read until the server's Bye, behind its last bytes, is
    // out: those bytes then wait in the one-off for stdout.
    shutdown.begin();
    next_event(&mut events, |e| {
        e.event == EventKind::SessionDown && e.role == Some(SessionRole::Side)
    })
    .await;
    let mut got = Vec::new();
    timeout(BOUND, child.stdout.take().unwrap().read_to_end(&mut got))
        .await
        .expect("stdout still open after the session ended")
        .unwrap();
    let status = timeout(BOUND, child.wait()).await.unwrap().unwrap();
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .await
        .unwrap();
    assert_eq!(status.code(), Some(6), "{err}");
    assert!(
        got == data,
        "{} of {} bytes reached stdout: {err}",
        got.len(),
        data.len()
    );
    drop(stdin);
}

/// A one-off sees EOF and exits 6 at once when its ws link is reset, and
/// within the dead-peer bound when the link goes silent.
#[tokio::test]
async fn connect_stdio_exits_6_promptly_when_the_link_goes_down() {
    for freeze in [false, true] {
        let fx = Fixture::new(if freeze {
            "oneoff-freeze"
        } else {
            "oneoff-reset"
        });
        let echo = fx.path("e.sock");
        echo_server(&echo);
        let mut server_cfg = fx.server_cfg(vec![], &[&echo]);
        server_cfg.tuning.mux = MuxConfig {
            keepalive_interval_ms: 200,
            dead_peer_timeout_ms: 1_000,
            ..MuxConfig::DEFAULT
        };
        let server = spawn_server(server_cfg).await;
        let proxy = FaultProxy::start(server).await.unwrap();
        let file = fx.path("c.toml");
        std::fs::write(
            &file,
            "[mux]\nkeepalive_interval_ms = 200\ndead_peer_timeout_ms = 1000\n",
        )
        .unwrap();
        let mut child = one_off(&fx, &proxy.url(), "ws", &peer(&echo))
            .arg("--config")
            .arg(&file)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        stdin.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        timeout(BOUND, stdout.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"ping");

        let downed = Instant::now();
        if freeze {
            proxy.freeze();
        } else {
            proxy.reset();
        }
        let mut rest = Vec::new();
        timeout(BOUND, stdout.read_to_end(&mut rest))
            .await
            .expect("stdout still open after the drop")
            .unwrap();
        let status = timeout(BOUND, child.wait()).await.unwrap().unwrap();
        let took = downed.elapsed();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .await
            .unwrap();
        assert_eq!(status.code(), Some(6), "freeze={freeze}: {err}");
        assert!(
            err.contains("culvert connect: tunnel_down"),
            "freeze={freeze}: {err}"
        );
        let bound = match freeze {
            false => Duration::from_millis(500),
            true => Duration::from_millis(2_000),
        };
        assert!(took < bound, "freeze={freeze}: exited after {took:?}");
        drop(stdin);
    }
}

/// The one-off's exit codes: 3 for the server's policy, 4 for a dial that
/// fails, 5 for no tunnel; `--forward` and `--take-over` do not go with it.
#[tokio::test]
async fn connect_stdio_exit_codes() {
    let fx = Fixture::new("oneoff-codes");
    let missing = fx.path("missing.sock");
    let server = spawn_server(fx.server_cfg(vec![], &[&missing])).await;
    let url = format!("http://{server}");

    let ran = run(
        &mut one_off(&fx, &url, "ws", "peer:unix:/var/run/docker.sock"),
        b"",
    )
    .await;
    assert_eq!(ran.code, Some(3), "{}", ran.err);
    assert!(
        ran.err
            .contains("culvert connect: not_allowed: not in --allow-dial"),
        "{}",
        ran.err
    );

    let ran = run(&mut one_off(&fx, &url, "ws", &peer(&missing)), b"").await;
    assert_eq!(ran.code, Some(4), "{}", ran.err);
    assert!(
        ran.err.contains("culvert connect: dial_failed: "),
        "{}",
        ran.err
    );

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nowhere = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let ran = run(&mut one_off(&fx, &nowhere, "ws", &peer(&missing)), b"").await;
    assert_eq!(ran.code, Some(5), "{}", ran.err);
    assert!(
        ran.err.contains("culvert connect: no tunnel: "),
        "{}",
        ran.err
    );

    for extra in [
        ["--forward", "unix:/a => peer:unix:/b"],
        ["--take-over", "--take-over"],
    ] {
        let mut cmd = one_off(&fx, &url, "ws", &peer(&missing));
        cmd.arg(extra[0]);
        if extra[0] == "--forward" {
            cmd.arg(extra[1]);
        }
        let ran = run(&mut cmd, b"").await;
        assert_eq!(ran.code, Some(2), "{}", ran.err);
        assert!(ran.err.contains("cannot be used with"), "{}", ran.err);
    }
}

// ---------------------------------------------------------------------------
// The binaries
// ---------------------------------------------------------------------------

/// `culvert serve` and `culvert connect` open the control socket their
/// config names, carry `culvert stdio` both ways, and remove it as they
/// stop.
#[tokio::test]
async fn serve_and_connect_open_their_control_sockets() {
    let fx = Fixture::new("procs");
    let (server_echo, client_echo) = (fx.path("se.sock"), fx.path("ce.sock"));
    echo_server(&server_echo);
    echo_server(&client_echo);
    let keys = |ours: &snow::Keypair, peer: &snow::Keypair, name: &str| {
        let (key, public) = (
            fx.path(&format!("{name}.key")),
            fx.path(&format!("{name}.pub")),
        );
        std::fs::write(&key, STANDARD.encode(&ours.private)).unwrap();
        std::fs::write(&public, STANDARD.encode(&peer.public)).unwrap();
        vec![
            "--our-key".to_string(),
            key.display().to_string(),
            "--peer-pub".to_string(),
            public.display().to_string(),
        ]
    };
    let config = |name: &str, ctl: &Path| {
        let file = fx.path(name);
        std::fs::write(
            &file,
            format!("[control]\nsocket = \"{}\"\n", ctl.display()),
        )
        .unwrap();
        file
    };
    let (server_ctl, client_ctl) = (fx.path("s.ctl"), fx.path("c.ctl"));
    let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);

    let mut serve = culvert();
    serve
        .args(["serve", "--listen", &addr.to_string(), "--base-path", "/"])
        .args(keys(&fx.server, &fx.client, "server"))
        .arg("--allow-dial")
        .arg(format!("unix:{}", server_echo.display()))
        .arg("--config")
        .arg(config("s.toml", &server_ctl))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut serve = serve.spawn().unwrap();
    wait_for_path(&server_ctl).await;
    let mut connect = culvert();
    connect
        .args(["connect", &format!("http://{addr}")])
        .args(keys(&fx.client, &fx.server, "client"))
        .arg("--allow-dial")
        .arg(format!("unix:{}", client_echo.display()))
        .arg("--config")
        .arg(config("c.toml", &client_ctl))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut connect = connect.spawn().unwrap();
    wait_for_path(&client_ctl).await;

    for (ctl, echo) in [(&server_ctl, &client_echo), (&client_ctl, &server_echo)] {
        let ran = run(&mut stdio_cmd(ctl, &peer(echo)), b"through the binaries").await;
        assert_eq!(ran.code, Some(0), "{}: {}", ctl.display(), ran.err);
        assert_eq!(ran.out, b"through the binaries");
        let ran = run(&mut stdio_cmd(ctl, "peer:unix:/var/run/docker.sock"), b"").await;
        assert_eq!(ran.code, Some(3), "{}", ran.err);
    }

    for (child, ctl) in [(&mut connect, &client_ctl), (&mut serve, &server_ctl)] {
        // SAFETY: kill only signals the child this test started.
        unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) };
        let status = timeout(LONG, child.wait()).await.unwrap().unwrap();
        assert_eq!(status.code(), Some(0));
        assert!(!ctl.exists(), "{} left behind", ctl.display());
    }
}
