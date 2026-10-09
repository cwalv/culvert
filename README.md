# culvert

A single-binary tunnel that carries **Unix-domain (and TCP) sockets** over a
**long-poll HTTP** channel, with an in-channel **Noise** handshake so the payload
stays confidential end-to-end — even across intermediaries that terminate TLS.

It targets one specific shape of problem: a process in a **locked-down cell** that
can only reach the internet through an **authenticated forward proxy** which
(a) kills *silent* connections after ~10s, (b) MITM-terminates TLS, and (c) accepts
**no inbound** connections at all.

## Topology

```
other procs ──▶ /tmp/x.sock      [culvert serve]      this box, behind nginx :443
                     │  (local unix socket)
                     ▼
     Noise( mux( long-poll HTTP ) ) ── ciphertext ──┐
                                                     │  cell egress proxy (MITM; kills silence)
                                                     ▼
                            [culvert connect] ──▶ /run/hatch/y.sock   in the cell
```

- The **cell runs `connect`** — it can only dial out.
- **This box runs `serve`** behind nginx; nginx owns the public TLS cert.
- The **client always initiates**: the server pushes down a held SSE stream and
  the client POSTs upstream. Both flows are cell-initiated.

## Layers

1. **Transport** — moves opaque messages across the egress proxy. Two impls,
   negotiated by `culvert connect --transport {auto,ws,sse}` (default `auto`):
   a real full-duplex **WebSocket** (`ws`, preferred — genuine two-way traffic
   instead of a request/response emulation) and the original **SSE-down +
   POST-up** (`sse`, fallback for a proxy that won't `CONNECT` a WebSocket
   through). Both honor `https_proxy`/`http_proxy` and the cell CA bundle; `ws`
   tunnels through the proxy via HTTP `CONNECT`. `auto` tries `ws` first and
   falls back to `sse` on failure or after `transport.setup_timeout_ms`;
   `culvert serve` runs both simultaneously, capping what an unauthenticated
   client can make it hold (one message, and `/poll` sessions awaiting a
   handshake); the client likewise holds at most one message's worth of an
   SSE event. Over `sse` a `/push` body carries every segment queued behind
   the previous one, toward a server that says it takes them.
   *[M2, 0.3.0]*
2. **Secure channel** — `Noise_XK_25519_ChaChaPoly_BLAKE2s`: each side pins the
   other's static public key (mutual auth) with ephemeral forward secrecy. The
   proxies see only ciphertext. The handshake payloads carry each side's
   protocol version and build: a protocol mismatch is refused on both sides,
   a build mismatch warned; `GET <base>/version` and `culvert --version` say
   the same. *[M1 ✓]*
3. **Mux** — per-stream `Open / Data / Credit / Close` with credit-based
   backpressure against the receive window each side advertises in its
   handshake (2 MiB over either transport), plus a `Ping` both ways every 4s: a peer that announced it in
   the handshake and then falls silent for 12s is declared dead, and every
   forwarded connection is closed. *[M3]*
4. **Forwarder** — binds listeners, maps each connection to a stream, dials the
   target endpoint on the peer. The listeners are bound once the first
   session is admitted and stay bound across reconnects: a connection made
   while the tunnel reconnects waits for the next session rather than being
   refused. *[M4]*

## Usage

```sh
# one-time: mint a keypair on each side, then exchange the .pub files
culvert keygen -o server        # -> server.key (0600 from creation), server.pub
culvert keygen -o client        # -> client.key (0600 from creation), client.pub

# this box (behind nginx; see deploy/nginx-culvert.conf):
culvert serve --listen 127.0.0.1:8787 --base-path /culvert \
  --our-key server.key --peer-pub client.pub \
  --forward 'unix:/tmp/hatch-daemon.sock => peer:unix:/run/hatch/daemon/http-api.sock'

# in the cell (picks up https_proxy from the environment):
culvert connect https://YOUR.DOMAIN/culvert \
  --our-key client.key --peer-pub server.pub
```

## One main session per key

The server holds one **main** session for its client key, and that session
owns the forwards on both ends. A second main session while it is live is
refused: the server logs a warning and tells the newcomer why (where the live
session connected from, since when, when it was last heard). The newcomer
binds none of its forwards, keeps redialing with its usual backoff and logs
the refusal once per `session.refusal_log_interval_ms` (a minute); with
`[reconnect] enabled = false` it exits non-zero.

`culvert connect --take-over` (or `session.take_over = true`) ends the live
session instead. Both the server and the bumped client log `taken over by
<addr>`; the bumped client releases its forward listeners, waits
`reconnect.bumped_backoff_ms` (five minutes) before redialing, and no longer
takes over itself, so two clients never fight.

A lost session never holds the slot: one the server has not heard from for
the dead-peer timeout, or one whose own client reconnects (a drop the server
has not noticed yet), is replaced at once. **Side** sessions, which a client
asks for in its handshake, own no forwards, coexist with the main session and
with each other, and never bump or get refused; a client will not open one to
a server from before this scheme, which would make it the main session. A
client from before this scheme is refused by closing its connection, but only
after it has bound its forwards (unlinking any unix listen path first), so
stop an older client on the main client's host rather than leave it to be
refused: each of its redials takes the main client's unix sockets.

## Reconnects, bind failures and stopping

Each side binds its forward listeners when its first main session is
admitted and keeps them until it stops. Between sessions a new local
connection is held for up to `forward.session_wait_ms` (30 s) and relayed
once the next session is up, then closed if none comes; so a forward's
socket being there, or taking a connection, does not mean the tunnel is
up. While the peer drains for a shutdown, new connections wait for its next
session too. A forward that
cannot be bound stops `connect` at once, and costs `serve` only that
forward (the session and the other forwards run, and the next session tries
it again); either way the error names the path, who owns the file in the
way and who culvert runs as. A dial the peer cannot make, including one
that misses `forward.dial_timeout_ms`, closes the stream on both sides with
the cause. When a session goes down, what the peer had sent before it is
still handed to each forwarded socket (for up to `forward.down_drain_ms`),
then the socket is closed.

On SIGTERM or SIGINT a side stops taking local connections and removes its
unix socket files, gives open connections up to `session.shutdown_drain_ms`
to finish, flushes what it has queued and tells the peer it is shutting
down (both ends record cause `shutdown`), then exits 0. Both sides log their
own public key and the pinned `--peer-pub` at start; a server refusing a
client key names the key it was presented.

## One stream on stdin and stdout

`culvert stdio` pipes its stdin and stdout through one new stream to an
endpoint on the peer, over the tunnel of the `serve` or `connect` already
running on this host. Nothing is declared per target: the peer's
`--allow-dial` alone decides what it will dial, in either direction (host to
cell through `serve`, cell to host through `connect`). The running culvert
opens a control socket when its config names one:

```toml
[control]
socket = "/run/culvert-8787/control.sock"
group = "culvert"        # empty: the process's own group
```

```sh
culvert stdio --socket /run/culvert-8787/control.sock peer:unix:/run/app.sock
culvert stdio --config /etc/culvert/serve.toml peer:tcp:127.0.0.1:3000
```

Each process needs a control socket of its own: one that finds its path held
by another live culvert does not start. Under systemd give each unit its own
`RuntimeDirectory=` (a directory two units share is removed when either
stops). A stream goes only over a peer of this build or later, which dials
only what its `--allow-dial` lists and says why it refused a stream; over an
older peer, which may dial anything it can reach and whose refusal would read
as a clean empty stream, the request fails with `old_peer` (exit 9).

The socket is mode 0770 and owned by `control.group` from the moment it
exists, whatever the umask, so only culvert's user and that group can reach
it, and it is removed when culvert stops. Whoever can connect to it reaches
every endpoint the peer allows. A stream waits up to
`forward.session_wait_ms` for a session, like a forwarded connection; many
can run at once, each a new stream on the live session: no setup round
trip of its own (on loopback a 1-byte echo takes 0.3 ms over the control
socket, 3.5 ms for a whole `culvert stdio` process).

`culvert connect URL --our-key ... --peer-pub ... --stdio peer:unix:/run/app.sock`
needs no culvert running: it sets up a **side** session of its own (it binds
no forwards, never bumps the main session and is never refused by it), opens
one stream, and ends the session with a `Bye` once both directions have
ended. It pays the whole setup (TCP, `CONNECT`, TLS, Noise) each time:
hundreds of milliseconds through the egress proxy.

Either way EOF on stdin half-closes the stream toward the peer, the peer's
EOF closes stdout while stdin still flows, and the exit code says how the
stream ended (stderr names the cause). When the tunnel goes down, what the
peer sent before still reaches stdout, which then closes, and the code is 6.

| code | meaning |
|---|---|
| 0 | both directions ended cleanly: neither end reported a failure. As over TCP, it does not prove the peer's endpoint read the last bytes: a failure there after both directions ended is not reported |
| 1 | anything else: a config or key file, stdin or stdout failing, an interrupt, or the stream failing at the peer's endpoint (`io_error`) |
| 2 | bad command line, or no control socket named |
| 3 | `not_allowed`: the peer's `--allow-dial` does not list the endpoint |
| 4 | `dial_failed` / `dial_timeout`: the peer could not reach the endpoint |
| 5 | no tunnel: none came up within `forward.session_wait_ms`, the daemon is not the main session, or the one-off session could not be set up |
| 6 | the tunnel went down, or the peer or the daemon stopped, while the stream was open |
| 7 | the control socket is missing, refuses connections (no culvert running) or denies this user |
| 8 | control protocol error |
| 9 | `old_peer`: the peer's build predates stdio streams; upgrade it |

## Configuration

Both `serve` and `connect` take `--config <path>`: a TOML file of tuning
values (keepalive and dead-peer intervals, timeouts, backoffs, buffer and
window sizes). Every key is optional and an omitted one keeps its default, so
no file at all means the shipped behaviour. Write only the keys you change:
a file listing every key pins today's defaults across later upgrades. Units
are in the key names:

```toml
#:schema ./culvert-config.schema.json

[forward.probe]
idle_ms = 120000
```

```sh
culvert config schema > culvert-config.schema.json   # next to the config file
culvert config defaults                              # every key at its default, for reference
culvert connect ... --config culvert.toml
```

Write the schema with the same binary that reads the config: it rejects keys
it does not know, and a newer schema may list some. Unknown keys, wrong types
and inconsistent values (a dead-peer timeout not above twice the keepalive
interval, say) are rejected at startup with the key path. The schema (also
committed as `schema/culvert-config.schema.json`) describes every key, its
unit and default, and which values are constrained by the peer's: the mux
keepalive must stay under half the peer's dead-peer timeout; the server's
SSE session grace must exceed the client's redial backoff cap;
`reliable.max_unacked_bytes` should hold one of the peer's
`transport.sse.receive_window_bytes` windows per busy stream, or busy
streams on a slow link share it and each moves less than a window per
round trip;
`mux.receive_window_bytes` sets how far ahead the peer may send each
stream, and so what this side may queue per stream; and
`mux.unadvertised_window_bytes` is what an older peer, one that advertises
no window, may have to queue per stream. Change those on both ends
together. An older binary refuses `--config`; add the flag
only with a binary that has it.

## Events and telemetry

Each side writes one JSON object per line to stderr (the journal under
systemd) at every transition: `session_up`, `session_down`, `forward_bound`,
`forward_unbound` (for the process: `session` is null), `forward_bind_failed`
(a server forward it could not bind), `stream_open` and `stream_closed`.
Every line has the same fields, null where one does not apply:

```json
{"ts":"2026-10-09T09:12:38.308Z","schema":"culvert.event.v1","side":"client",
 "event":"session_down","session":"d4b4c1dc30673337","instance":"ed94a5...",
 "role":"main","peer_key":"w/7/fJrJHqoJPu7k","peer_addr":"https://culvert.cwa.lv/",
 "transport":"ws","build":"7cdc42a30cf2","protocol":1,"peer_build":"7cdc42a30cf2",
 "peer_protocol":1,"cause":"peer_closed","reason":"transport closed","listen":null,
 "forward":null,"stream":null,"bytes_out":5,"bytes_in":5,"duration_ms":1326,"rtt_ms":1.673}
```

`session` is the same on both ends (the start of the Noise handshake hash),
`peer_key` is the start of the peer's `.pub` file, and `peer_addr` is where
the client connected from (`X-Forwarded-For` first) on the server and the
URL dialed on the client. A session's end, or a stream's failure, carries a
`cause`: `peer_closed`, `ping_timeout`, `decrypt_error`, `transport_error`,
`session_gone` (an sse resume the server no longer holds: it restarted),
`session_expired`, `refused`, `taken_over`, `superseded`,
`handshake_timeout`, `handshake_failed`, `protocol_mismatch`, `no_verdict`,
`setup_failed`, `forward_failed`, `closed`, `stopped`, `shutdown`; for
streams `tunnel_down`, `io_error`, `dial_failed`, `dial_timeout`,
`not_allowed`, `bad_spec`, `shutdown`, on both sides of the stream (a
stream whose local socket fails ends `io_error` on both sides). Every
refused attempt is an event, though the log line about refusals is
throttled. Idle forward probes emit none. A stdio stream's events have
`listen` `stdio`; a `connect --stdio` session's have `role` `side` and end
with cause `closed`.

With `[events.otlp] endpoint = "http://127.0.0.1:4318/v1/logs"` the same
events also go as OTLP/HTTP JSON log records to that collector, batched, and
dropped (and counted) rather than queued without bound when it is slow or
down; failed POSTs are retried ever less often, up to
`events.otlp.retry_max_ms` apart, and a process that exits sends what it
still holds first. The export never uses `http_proxy`/`https_proxy`.
Diagnostic only: an event line stderr cannot take is lost, and costs the
tunnel nothing.

The human log lines on stdout (stderr for `stdio` and `connect --stdio`,
whose stdout carries the stream) say when a session opens and closes, with its
transport, peer address, session, duration (`lived_s=`) and cause, after the
same words as before (`culvert connect: tunnel dropped`, `session from …
ended`). The once-a-minute
`telemetry:` line per forward ends with `rtt_ms=`, the main session's latest
ping round trip (`none` until one is measured, and toward a peer from before
it).

## Development

```sh
cargo test                               # unit + integration tests
cargo run --release --example bench      # benchmark: markdown summary on stdout
cargo run --example faultproxy -- --target 127.0.0.1:18787  # link faults by hand
```

The benchmark runs `serve` and `connect` as real processes on loopback and
reports throughput (1 B to 100 MB, both directions, tcp and unix forwards),
echo latency, parallel transfers, tunnel start time and CPU/RSS per process,
over ws and sse (and chisel, if it is on PATH); `--rtt-ms 40` adds latency
between the two. The fault proxy adds delay, freezes the link, kills silent
connections like the egress proxy, or resets them; the liveness tests use it
as a library (`culvert::faultproxy`). Point it only at a `serve` you started
yourself, never at a deployed one. See `AGENTS.md` for both.

## Deployment prerequisites (server side)

- Public DNS name → this box, and TCP 443 reachable from the internet.
- A **publicly-valid** TLS cert (Let's Encrypt). Not optional: the cell's egress
  proxy connects to us as a client and validates our cert against public CAs
  before re-signing to the cell — a self-signed cert gets rejected. (ACME
  `http-01` also needs port 80 reachable.)
- The nginx location in `deploy/nginx-culvert.conf` (note the two load-bearing
  `proxy_buffering off` / HTTP-1.1 settings).
- The first connection from the cell trips the cell's egress-approval tap, so the
  domain has to be approvable there.

## Security notes

- Noise gives payload confidentiality across *both* the egress proxy and nginx;
  neither can read forwarded bytes. The outer TLS legs are just envelope.
- The proxies still see connection *metadata* (that you connect, and to where).
  This uses the sanctioned egress path — it does not hide from it.
- Forwarding privileged sockets (e.g. a cell's control-plane sockets) makes them
  reachable from wherever `serve` runs. Scope `--forward` targets accordingly.
- A control socket reaches every endpoint the peer's `--allow-dial` lists,
  chosen per call: anyone in `control.group` can use them all. Keep the
  peer's allowlist to what the tunnel is for. A peer from before stdio
  streams is never asked to dial for one (exit 9), since it may police no
  dials at all.

## Status

**0.3.0 (current):** the full stack is wired end to end over **two**
transports. `serve` and `connect` complete the Noise handshake over either a
real full-duplex WebSocket (`ws`, preferred — one binary frame per transport
message each way, no request/response emulation) or the original SSE-down +
POST-up HTTP transport (`sse`, the fallback), negotiated by `connect
--transport {auto,ws,sse}` (`auto` tries `ws` then falls back). Above either
transport: a stream multiplexer with credit-based backpressure over the
secure channel, and the socket forwarder (bind/accept locally + open a mux
stream, or accept a peer `Open` + dial locally), relaying with
`copy_bidirectional`. This dual-transport model exists because SSE/POST is a
poor fit for genuinely interactive, low-latency traffic (e.g. a NIP-42 WS
handshake) tunneled through it — every direction switch pays a full HTTP
round trip; a real WebSocket gives that traffic genuine full duplex, with the
HTTP transport kept as a fallback for proxies that only tolerate plain HTTP.

Integration tests drive a client-side Unix socket through the real transport
+ Noise + mux + forwarder to a server-side echo Unix socket and back
(exercising credit replenishment on a payload several times
the receive window), a full-duplex bulk transfer over a real WebSocket crossing
the credit window in both directions at once, and `auto` transport fallback
to SSE/POST when the WS route is unreachable. `cargo test` covers
the crypto spine, both transports, reconnect/resume for the HTTP transport,
the mux (including concurrent streams and backpressure), the forward-spec
parser, and these end-to-end paths.

Remaining before this is production-ready: a simulator for nginx's buffering
(the fault proxy covers the egress proxy's ~10s silence kill), and nginx needs WS-upgrade headers on the culvert location to carry `/ws` through
in production (see `deploy/nginx-culvert.conf`) — not yet done for the live
deployment below.
