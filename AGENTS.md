# culvert — agent working notes

Instructions and design context for an agent working on this repo. Pair with
`README.md` (user-facing overview) and read the `src/` files for exact APIs.

## What this is

A single Rust binary that tunnels **Unix/TCP sockets over a long-poll HTTP
channel**, with an in-channel **Noise** handshake so payloads stay confidential
end-to-end across intermediaries that terminate TLS. It exists for one shape of
problem: a process in a **locked-down cell** that can only egress through an
**authenticated forward proxy** which (a) kills *silent* connections after ~10s,
(b) MITM-terminates TLS, and (c) accepts **no inbound** connections.

Those three constraints explain every design choice below — keep them in mind:
- **~10s silence cutoff** → the mux sends a `Ping` both ways every **4s**, the
  client's WebSocket pings every 4s, and the held SSE stream emits a keepalive
  comment every **8s**; a silent hold gets finalized by the proxy with a
  premature `200`.
- **TLS is MITM'd** → confidentiality comes from the Noise layer *inside* the
  HTTP body, never from the outer TLS.
- **No inbound** → the cell is always the client and dials out; the server pushes
  down a held stream and the client POSTs up. Every byte is cell-initiated.

## Hard rules

- The repo lives in the project-aop weave (`github/cwalv/culvert` inside a
  project-aop workweave). Work ONLY in the worktree you were given; never touch
  `/home/cwa/culvert` (a legacy clone) or any other workweave. Tracker and
  weave operations (`bd`, `rwv`) belong to the session that dispatched you.
- **Never** use `git --force`, `git ... --no-verify`, or bypass a precondition.
  Satisfy it or stop and ask.
- **No detached / background / self-respawning loops or long-running processes.**
  Tests must be bounded and terminate (use timeouts).
- This is **pre-alpha**: implement the clean, ideal shape and update all callers.
  No back-compat shims/proxies. Delete code and comments you obsolete (no
  "X was removed" tombstones).
- Commit per logical milestone. End every commit message with this exact line:

  `Claude-Session: https://claude.ai/code/session_01NEumArH3vdfmGrKbywqYSo`

- If genuinely blocked, STOP and report what's done + committed and the blocker.
  Don't thrash. Report progress through commits.

## Build / test

- From the repo root: `cargo build`, `cargo test`. Rust 1.96 is installed.
- **Toolchain limits on this box:** no `cmake`, no `nasm`, no `openssl-dev` (only
  `cc`). So use **pure-Rust deps only** — `reqwest` uses `rustls` + `ring`,
  crypto is RustCrypto via `snow`, framing is `postcard`. Do NOT add deps that
  need a C build system (`aws-lc-rs`, `native-tls`/openssl, etc.).

## Preliminary / manual testing

Beyond `cargo test`, smoke-test the running binary from the bottom up. Mint throwaway
keys first: `culvert keygen -o /tmp/server && culvert keygen -o /tmp/client`.
The local steps use port 18787 (the fault proxy 19787): 8787 and 8788 are the
deployed services on chost, and nothing here may dial them.

1. **Server HTTP surface** — run
   `culvert serve --listen 127.0.0.1:18787 --base-path / --our-key /tmp/server.key --peer-pub /tmp/client.pub`,
   then in another shell:
   - `curl -s localhost:18787/healthz` → `culvert ok`; `curl -s
     localhost:18787/version` → `{"version":…,"build":…,"protocol":…}`.
   - `curl -sN --max-time 10 localhost:18787/poll` → a hello event immediately, then
     a `: ka` keepalive at ~8s. If it hangs silently, buffering is broken.
2. **Local loopback end-to-end** (no cell, no nginx) — server as above but add a
   `--forward` pointing at a local target (e.g. a `nc -lU /tmp/echo.sock` echo or an
   existing service); run `culvert connect http://127.0.0.1:18787 --our-key /tmp/client.key
   --peer-pub /tmp/server.pub --forward '...'`; connect to the client-side listener and
   verify bytes round-trip. This exercises handshake + mux + forwarder without any proxy.
3. **Through nginx** — `curl -s https://culvert.cwa.lv/healthz` and
   `curl -sN --max-time 10 https://culvert.cwa.lv/poll` (validates DNS, cert, and that
   `proxy_buffering off` is live).
4. **The cell leg (only testable from inside the cell)** — from the cell,
   `curl -N https://culvert.cwa.lv/poll` against a running server: confirm the egress
   proxy holds the SSE stream (hello + 8s keepalives, no premature `200`). This is the
   one assumption that can't be verified off-cell.

5. **Liveness** — with step 2 running and a forwarded connection open on each
   side, `kill -9` the client: the server-side sockets get EOF at once (ws) or
   within 12s (sse). Then `kill -STOP` a fresh client: the server-side sockets
   get EOF within 12s; on `kill -CONT` the client's own sockets close at once
   and it reconnects, its new session owning the forwards. Never run this
   against the deployed services.
6. **Link faults** — put the fault proxy between step 2's `connect` and
   `serve`: `cargo run --example faultproxy -- --target 127.0.0.1:18787
   --listen 127.0.0.1:19787`, then `culvert connect http://127.0.0.1:19787 ...`,
   and type `delay 20`, `freeze`/`thaw`, `silence 10000`, `cut`, `reset` or
   `stats` on its stdin (see below). `--delay-ms`/`--silence-ms` set faults at
   start; it keeps running at the end of stdin, until `quit` or ctrl-c. Never
   point it at the deployed services (8787/8788 on chost).

Kill any manually-started `serve`, `connect` or fault proxy when done — never
leave one running.

## Test tools

**Fault proxy** (`src/faultproxy.rs`, `culvert::faultproxy`). A TCP proxy
for the link between `connect` and `serve`, standing in for the egress proxy
and the route behind it. `FaultProxy::start(target)` binds an ephemeral
loopback port (`url()` is what `connect` dials); faults change at runtime and
apply to live connections:
- `set_delay(d)`: `d` added to every byte each way (RTT + 2d), order kept.
- `freeze()` / `thaw()`: forward nothing either way and dial nothing
  upstream, with no FIN or RST (a black-holed route, a paused VM); `thaw`
  delivers what was held.
- `set_silence_cutoff(Some(d))`: FIN both ends of a connection that carried
  no byte either way for `d` (the egress proxy's ~10 s kill).
- `cut()`: FIN every live connection; `reset()`: RST both ends of every live
  connection (`SO_LINGER` 0); `retarget(addr)`: new connections dial `addr`.
- `events()` (a broadcast of `Opened`/`Closed(reason)`) and `stats()` let a
  test await what the proxy did instead of sleeping. Dropping the proxy
  closes everything.
`examples/faultproxy.rs` runs one by hand with the same faults as stdin
commands. `tests/liveness.rs` drives the whole stack through it: drops,
freezes measured against the dead-peer bound, silence cutoffs scaled down
through `Config::parse` (1.5 s cutoff, keepalives at 600 ms survive, at 2 s
lose a ws link while an sse session resumes), and resets (ws closes every
forward at once, sse resumes).

**Benchmark** (`examples/bench/`). One command, release build:

    cargo run --release --example bench -- [--reps 5] [--rtt-ms 40] [--only ws-fwd] ...

It spawns a file+echo server, then `serve` and `connect` per transport as
real processes on loopback (the example re-executes culvert's own CLI, so it
measures the library it was built with; `--bin <path>` measures another
culvert build, e.g. a base commit, and `--config <file>` passes a tuning file
to both). `--serve-bin` / `--connect-bin` pick each side's build alone, which
is how to measure a rollout state: a new serve with the cell's old client, or
the reverse. Each side gets `--allow-dial` only if its `--help` lists it, and
`--config` is refused up front for a build without it; a tunnel process that
exits early stops the run with its exit status and last log line. Phases (`--phases`): `throughput` (one GET of `--sizes`, 1 B to
100 MB), `latency` (`--lat-n` 200 B echoes on one stream, p50/p99, stopping
after `--lat-budget-ms`), `concurrency` (`--k` parallel `--k-size` GETs, tcp
targets), `setup` (process spawn to first byte, fresh tunnel each time).
Targets are `<ws|sse>-<fwd|rev>-<tcp|unix>` plus `direct-*` and, when
`chisel` is on PATH (or `--chisel <path>`), `chisel-*`: `fwd` listens on the
connect side so the payload flows down (serve to connect), `rev` listens on
the serve side. Target order rotates every repetition, cells print as median
[min-max], CPU and RSS come from `/proc` per named process (serve vs
connect), every GET checks each byte of the body against the file server's
pattern (a corrupting tunnel fails the cell instead of looking fast), and
every measurement is a JSON line in `<out>/rows.jsonl`
(`--summarize <rows.jsonl>` reprints the tables). Every request has a
deadline (`--req-timeout-ms`, 30 s); a failed cell is reported and its tunnel
restarted, so a wedge never hangs the run. `--rtt-ms` puts a fault proxy with
half that delay each way between connect and serve. The default run takes
about 5 minutes; with `--rtt-ms`, pick small `--sizes` (sse moves up at
~2.5 MB/s at 40 ms).

`cargo test` covers the harness: `tests/bench_harness.rs` (no libtest
harness, since the harness re-executes the binary it runs in) includes the
example's modules and runs a seconds-long ws+sse pass, failing on any failed
cell, a missing per-side CPU column or a serve/connect pid mix-up; the
example's own unit tests (`[[example]] test = true`) cover the report math and
the body check.

After `TCP_NODELAY`, byte-string payloads and advertised windows (24f8211
against 3468d22, `examples/bench` runs of each build by `--bin`,
interleaved, loopback):
ws echo p50 82 ms -> 0.21 ms; ws tunnel start to first byte 90 -> 8.6 ms;
100 MB over ws 110-123 -> 300-312 MB/s at 0.77 against 1.6 CPU-s per 100 MB;
16 parallel 10 MB GETs over ws 170 -> 530 MB/s; 100 MB over sse 81-83 ->
186-287 MB/s, and 16 parallel over sse pass 5 of 5 at 303 MB/s; at 40 ms RTT
a 10 MB ws GET runs at 43 MB/s (from 4.7). Bounding each stream's send
queue (against 9c06f17, same runs): 100 MB over ws 306-309 -> 445-492 MB/s,
16 parallel over ws 492 -> 658 MB/s with peak RSS 58 -> 16 MB per process,
sse within its run-to-run range (fwd 285 -> 274, 16 parallel 309 -> 296).
`forward.copy_buffer_bytes` 64 KiB against tokio's 8 KiB: 16 parallel over
ws 662 against 577-582 MB/s, at 0.70-0.74 against 0.79-0.83 CPU-s per 100 MB.
sse taking a `/push` 503 as backpressure, inbound segments first on the
server, batched `/push` bodies and its window at 2 MiB (against 6f7cc37,
interleaved, release): 16 parallel 10 MB GETs over sse with a 2 MiB window
pass 5 of 5 (both ends declared the other silent in 3 of 3 before); 16
parallel up 179-188 -> 443-466 MB/s, down 303-310 -> 296-297; 100 MB up
189 -> 485 MB/s, down 307 -> 299; at 40 ms RTT a 10 MB GET over sse
2.9 -> 23 MB/s down, 0.3 -> 2.6 MB/s up (a 128 KiB body per round trip).
serve's peak RSS under 16 parallel grows with the window, 36 -> 73 MB.

Baseline at 211caf6 (24-core host, 5 reps), the numbers a change should move:
- **ws Nagle stall**: 200 B echo p50 82 ms over ws (sse 0.42 ms, chisel
  0.22 ms); a 1 B GET 41 ms; ws tunnel start to first byte 90 ms. No socket
  sets `TCP_NODELAY`.
- **Single stream**: 100 MB GET over ws 109-137 MB/s, sse 80-87, chisel
  317-421; ws spends ~0.8 CPU-s per 100 MB on each side, sse 1.4-1.9, chisel
  0.25-0.7.
- **Window bound**: at 40 ms RTT a 10 MB ws GET runs at 5 MB/s (chisel 38),
  the 256 KiB credit window per RTT; sse moves 1 MB at 0.11-0.18 MB/s.
- **SSE under parallel downloads**: 16 parallel 10 MB GETs fwd over sse fail
  in 4 of 5 runs: all 16 stall, both processes spin (~175% / 90% CPU), and the
  dead-peer timeout ends the session 12 s later (one run hit the 30 s
  deadline instead). rev and ws pass (83 and ~170 MB/s aggregate).

## Architecture (four layers, bottom to top)

1. **Transport** (`src/transport/`) — moves opaque, message-oriented frames
   across the proxy. Trait: `async send(Vec<u8>)`, `async recv() -> Option<Vec<u8>>`.
   Impls: `mem::duplex()` (in-memory pair, for tests), `http`
   (`HttpClientTransport::connect(base_url, cfg)` + server `transport_router(cfg, handler)`;
   SSE down as base64 `data:` events with 8s keepalive, raw POST up, keyed by
   `?sid=`), and `ws` (`WsClientTransport::connect(base_url, cfg)` + server
   `ws_router(cfg, handler)`; a real full-duplex WebSocket at `<base>/ws`, one
   binary frame per transport message each way). Both client transports honor
   `https_proxy`/`http_proxy` and load the cell CA bundle
   (`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/`REQUESTS_CA_BUNDLE`).

   **Dual-transport model (0.3.0):** `culvert connect --transport auto`
   (the default) tries `ws` first — a real full-duplex socket, tunneled
   through the egress proxy via HTTP `CONNECT` when `https_proxy` is set — and
   falls back to the `http` SSE/POST transport if the WS upgrade or `CONNECT`
   fails (a proxy that refuses to `CONNECT` a WebSocket, or one that doesn't
   support it at all) or misses `transport.setup_timeout_ms` (10 s; TCP,
   `CONNECT`, TLS and upgrade together, and on sse each `/poll` dial
   including resume redials, so a black-holed route never hangs setup). `--transport ws`/`--transport sse` force one or the
   other. This exists because SSE-down/POST-up is a poor fit for genuinely
   interactive, low-latency traffic tunneled through it (e.g. a NIP-42 WS
   handshake pays a full request/response round trip per direction-switch);
   `ws` gives that traffic real full duplex, while `sse` remains the fallback
   for proxies that only tolerate plain HTTP. `culvert serve` runs both
   `/poll`+`/push` and `/ws` simultaneously — see `serve.rs`'s
   `SessionHandler`, which boxes either transport as `Box<dyn Transport>`
   before the shared session logic (Noise + mux + forwarder) ever sees it.
   Unlike `http`'s reconnect/resume layer below, `ws` carries none of its own:
   a WebSocket is already an ordered, reliable, full-duplex stream for its
   lifetime, so a dropped WS ends the session outright (`connect`'s reconnect
   loop then dials a fresh session and renegotiates). A ws socket outlives its
   transport handle by at most `transport.ws.close_grace_ms` (2 s) to flush and send a Close,
   so a dead session never holds a connection open against a silent peer.

   A **reliable-delivery layer** (`src/transport/reliable.rs`) sits *below* Noise
   and *above* the raw HTTP link: it makes delivery lossless, in-order, gap-free,
   and deduplicated across reconnects, so `SecureChannel`/`Mux` never observe a
   drop. Every message carries a monotonic per-direction `seq`; each side keeps
   an unacked resend buffer (capped at `reliable.max_unacked_bytes` = 64 MiB: at
   the cap a side takes no more outbound messages until acks free room, so the
   mux writer waits; a link that drops or slows with many busy streams reaches
   it in normal operation, and a peer that stops acking for good is caught by
   the mux dead-peer deadline or the session grace). The receiver
   acks the highest contiguous `seq` delivered upward (piggybacked on `Data`,
   else flushed as a standalone `Ack` on a 5 ms timer, `reliable.ack_flush_ms`); the sender prunes on ack
   and **replays** unacked messages on reconnect; the receiver dedups by `seq`.
   The client (`HttpDialer`) re-`GET`s `/poll?sid&ack=<last_delivered>` with
   capped-exponential backoff (100 ms → 5 s) keeping the same `sid`, and keeps
   one POST in flight beside the SSE read so an upload never stalls the down
   stream. A server names on its `/poll` response (`culvert-push-batch`) the
   most bytes one `/push` body may carry, segments back to back; toward it
   the client posts everything queued behind the previous POST in one body,
   up to that and its own `transport.max_message_bytes` (toward a server
   without the header, one segment per body, as every build before read
   only the first). A `/push` answered `503` (the session's inbound queue is
   full) is posted again on the same link after `transport.sse.push_retry_ms`;
   a batch a hop answers `413` (a proxy's body limit) goes again one segment
   per body, as does everything after it on that link; any other failure
   redials. The client reads one sse event of at most
   the base64 of a `transport.max_message_bytes` message: a longer one, even
   before the server is authenticated, ends the transport (`Oversized`). The server
   (`SessionRegistry`) keeps each session — its `SecureChannel` + `Mux` +
   forwarder + resend buffer — alive across `/poll` requests, re-attaching the
   SSE sink by `sid`, taking inbound segments before it hands more down, and
   handing segments to the sink only as it has room (a stalled
   down stream never blocks inbound segments or teardown), and expiring an
   idle session only after a grace period
   (`reliable.session_grace_ms` = 30 s) with no reconnect (the mux deadline below
   usually ends a vanished client's session first). A resume (`ack > 0`) of a
   `sid` the server does not hold — it restarted, or the session expired — gets
   `410 Gone`: nothing can be replayed into a fresh session, so the client pump
   ends (`SessionGone`), the session ends, and `connect` starts a new one.
2. **Secure channel** (`src/secure.rs`) — `Noise_XK_25519_ChaChaPoly_BLAKE2s`.
   `SecureChannel::initiator(transport, local_priv, remote_pub)` /
   `::responder(transport, local_priv, expected_peer_pub)`, then `send`/`recv`.
   Each side pins the other's static public key (mutual auth) + forward secrecy.
   One Noise message ≈ 65519 plaintext bytes max.
3. **Mux** (`src/proto.rs` frames; `src/mux.rs`) — many logical streams over one
   secure channel. Frames: `Open{id,dial}`, `Data{id,bytes}`, `Credit{id,bytes}`,
   `Close{id,error}`, `Ping`, the server's session verdict `Admitted`, and
   `Bye{cause,reason}` (the server's refusals and replacements, either
   side's `shutdown`, and a one-off client's `done`; sent only to a peer
   whose record carries `admission`); `postcard`-encoded (payloads as byte strings,
   which encode exactly as a sequence of `u8`), one frame per Noise message.
   `mux.max_chunk_bytes` = 16 KiB per Data payload, a limit the sender sets
   for itself: the receiver accepts any `Data` that fits one Noise message.
   **Credit-based backpressure is required**: each side advertises its
   per-stream receive window in its handshake record (`window`:
   `mux.receive_window_bytes` = 2 MiB over ws, `transport.sse.receive_window_bytes`
   = 2 MiB over sse), and a stream's sender may only send up to the receiver's
   window ahead of its credit, taking whatever credit there is at once. The
   receiver holds at most its window per stream (more fails the stream) and
   returns `Credit` once `mux.credit_batch_bytes` (48 KiB) are drained to the
   local socket or more than half the window is outstanding. A peer that
   advertises no window (every build before the field) is sent
   `mux.unadvertised_window_bytes` (256 KiB), credited on every read, and not
   bounded, as before; what changed toward it is that credit short of a
   chunk is sent at once (builds before waited for a chunk's worth), so
   against an older receiver, which credits each read, `Data` frames can
   be smaller than a chunk. Each stream queues at most
   `mux.send_queue_bytes` (32 KiB) of `Data` ahead of the writer, so every
   frame (a new stream's `Open` and reply, `Credit`, `Ping`) waits behind a
   few chunks per busy stream rather than behind their windows: with 4
   streams saturating a 4 MB/s link (`tests/flow_control.rs`), a new
   stream's round trip takes 43 ms (2.5 s with the queue unbounded).
   Forwarded connections copy through
   `forward.copy_buffer_bytes` (64 KiB) buffers, and every TCP socket a
   session opens or accepts sets `TCP_NODELAY` (`transport.tcp_nodelay`,
   `forward.tcp_nodelay`). Stream handles are `AsyncRead + AsyncWrite` so the
   forwarder can `tokio::io::copy_bidirectional`.

   **Liveness** (`config::MuxConfig`): each side sends `Ping` every 4 s and says
   so in its Noise handshake payload (the liveness bit of `hello::Hello`);
   toward a peer whose record carries `pong` the ping is a `TimedPing`,
   answered with a `Pong`, and the latest round trip is the session's
   `rtt_ms` (in `session_down` and the telemetry line). A
   mux whose peer set it declares the peer dead after 12 s with no inbound
   frame, counting from the handshake. Builds before liveness send an empty
   payload and ignore ours, so they are never timed out and never time us
   out. A frame that does not decode is dropped (a later build of the same
   protocol may send one) and warned about once. The mux **goes down** when the transport ends, a frame
   fails to decrypt, the peer falls silent, `Mux::finish` has put its last
   frame on the transport, or `Mux::close` is called, and
   going down fails every stream, open or opened later: reads error once
   drained, writes error, `accept` returns `None`, and `Mux::closed()`
   resolves. Relays race their copy against `Mux::closed()`, so a forwarded
   local socket sees EOF (and refuses further writes) within the dead-peer
   bound of any drop, even one whose peer side had already half-closed.
   Once the mux is down a relay still hands its local socket what the peer
   sent before (a `Bye` goes out behind the last bytes) up to the peer's
   EOF, for at most `forward.down_drain_ms`, and ends at once when its
   local side's direction can no longer finish.
   `Mux::finish(bye)` sends its last frame (the `Bye`, or a `Ping` toward a
   peer without admission) behind everything already queued; after the mux
   goes down its driver closes the transport sink (`TransportSink::close`),
   and `Mux::flushed()` resolves once that is done: the ws socket has had
   its Close answered (its reader drains, so a socket is never closed with
   unread input, which would reset it and lose what it had not sent), the sse
   client has posted everything, the sse server pump has handed its backlog
   down. `Mux::close` drops whatever is still queued. A stream the accepting
   side does not take on is closed with `Close.error = "<cause>: <reason>"`
   (`dial_failed`, `dial_timeout`, `not_allowed`, `bad_spec`, `shutdown`);
   the listening side's stream then fails both ways with `mux::Refused`
   (older peers send no error and ignore ours).
4. **Forwarder** — binds the `--forward` listeners (`unix:`/`tcp:` per
   `forward::{Endpoint, Forward}`), maps each accepted connection to a mux stream
   carrying the peer-side dial spec; the peer dials that endpoint (within
   `forward.dial_timeout_ms`) and copies bytes. The listeners belong to the
   process, not the session (`forward::Listeners`, one per `SessionConfig`
   and its clones): the first main session admitted binds them, and they,
   their accept loops and idle probes live on across later sessions, each
   session publishing itself through a watch while it runs (held weakly, so
   the listeners never keep a tunnel up). A connection accepted while no
   session is up waits up to `forward.session_wait_ms` for the next one. A
   session whose peer refuses a stream with cause `shutdown` is draining:
   it takes no new connections, and the refused one starts over on the next
   session, what it had sent replayed first, unless the peer had answered
   it or it sent more than `forward.replay_bytes` (the draining side
   refuses before dialing anything, so a replay is never seen twice). A
   client whose forward cannot be bound ends `connect` (`forward::BindFailed`,
   naming the path, who owns the file in the way and who the process runs
   as); a server emits `forward_bind_failed`, keeps the session and its other
   forwards, and tries that forward again at its next main session. A client
   taken over or refused releases its listeners until it is admitted again,
   another client being the main one; a client whose session replaced
   another binds an address still in use again every `forward.bind_retry_ms`
   for up to `session.takeover_timeout_ms`, the client it replaced perhaps
   being on this host and still letting go of it. A unix path
   is unlinked on release only while it is still the socket this side bound
   (same device and inode).

**Handshake payload** (`src/hello.rs`): each side's Noise handshake payload
(msg2 from the responder, msg3 from the initiator, read only from an
authenticated peer) is a capability byte (bit 0: liveness) followed by a
JSON record `{protocol, build, transport, window, admission, role,
instance, take_over, pong, refusals}` (`window`, the sender's per-stream receive window, is
absent from builds before it; `admission` says the sender takes part in
admission; `role` (main/side, absent = main), `instance` and `take_over`
come from clients only; `pong` says the sender answers a `TimedPing`;
`refusals` says it dials only what its `--allow-dial` lists and closes a
stream it refuses or that fails with the cause, which stdio streams
require of their peer). Readers ignore fields they do
not know, so a later change adds a field (with a default) without a
protocol bump; anything an older reader would misread is a `hello::PROTOCOL` bump.
A reader compares `protocol` before it reads the rest of the record, so
another protocol may lay the record out anew and is still named. A peer of
another protocol is refused on both sides (`protocol mismatch:
the peer speaks protocol N (build X), this side speaks protocol M (build
Y)`); the initiator, which learns it first, still delivers msg3 and waits
for the responder to hang up, so the responder can log it too. A peer with
no record is taken as protocol 1: an empty payload is 13a38ed/b394fb3, the
capability byte alone dd24759; both are accepted and logged once, and
older builds read at most byte 0 of ours. A different build of the same
protocol is warned about once per change, as is a peer when either build is
`unknown`. `build` is the 12-character commit of the git checkout whose root is
this crate (or `CULVERT_BUILD` at build time, via `build.rs`), else
`unknown`; `GET <base>/version` and `culvert --version` report the same.

**Pre-authentication limits.** Before the Noise responder has pinned the
peer's key, a client can make the server hold at most one message of
`transport.max_message_bytes` (128 KiB; a WebSocket message or frame, on
both ends, or a `/push` body, else 413) and
`transport.sse.max_unauthenticated_sessions` (32) `/poll` sessions; one
more gets `503` until one authenticates (`Transport::authenticated`) or
hits the handshake deadline. A ws connection holds no session until it
upgrades and is bounded by the handshake deadline alone. The client in turn
holds at most one sse event of such a message (its base64) from a server or
a hop it has not authenticated, and one WebSocket message.

**Session** (`src/session.rs`) ties layers 2-4 together identically on both
ends: `establish` runs the Noise handshake under a 10 s deadline
(`session.handshake_timeout_ms`), checks the peer's protocol and starts the
mux, returning a `Session` (its mux, the peer's hello and its lifecycle
events); `run` forwards both ways until the mux goes down or a stop
signal fires, then closes the mux so stray relays fail too, and returns an
error saying why for every end but the stop (the peer's `Bye`, the mux's
`Down`, or the forwarder's failure).

**Shutdown** (`session::Shutdown`, `SessionConfig.shutdown`). `serve` and
`connect` begin it on the first SIGTERM or SIGINT. Each running session then
ends through `session::shut_down`: the listeners are released (unix paths
unlinked), open streams get `session.shutdown_drain_ms` to finish while new
ones from the peer are refused with `shutdown`, then `Bye{cause: Shutdown}`
goes out behind everything queued and the session waits up to
`session.shutdown_flush_ms` for `Mux::flushed`; both ends emit
`session_down` with cause `shutdown` (on ws this is how a client tells a
server restart from `peer_closed`). `serve` waits for its sessions (bounded
by the drain plus twice the flush), `connect` stops redialing, and both exit
0.

**Stdio streams** (`src/control.rs`, `src/stdio.rs`). A running `serve`
or `connect` whose config sets `control.socket` opens a control socket
(`ControlSocket::bind`): bound in a fresh 0700 directory beside the path,
given `control.group` and mode 0770 there, and renamed into place, so it is
never reachable with looser permissions whatever the umask; a path holding
a non-socket, or a socket a connect probe reaches, is refused; it is
removed when the shutdown begins, only while it is still the socket bound
there. `culvert stdio <peer:ENDPOINT>` connects, sends one JSON line
`{"dial": ...}`, then its stdin raw, shutting its write half at EOF. The
daemon (`control::run`) carries the connection exactly as a forwarded one
(`Listeners::carry`: the live main session, `forward.session_wait_ms`,
replay on a draining peer, stream events with `listen` `stdio`, one shared
`stdio` stat so callers cannot grow the registry), but only over a session
whose peer's record has `refusals` (else `END` cause `old_peer`), and answers in frames,
`[tag u8][len u32 BE][payload]`: `DATA`, `EOF` (the peer's EOF: the client
closes stdout, which it owns as fd 1, while stdin still flows) and last
`END`, JSON `{cause, reason}`. The answer is framed so a tunnel lost after
bytes flowed is told from a clean end. `culvert connect --stdio
<peer:ENDPOINT>` (`stdio::one_off`) runs one `SessionRole::Side` session
with no reconnect and no forwards (stopping before handshake message 3 at a
server without `admission` and `refusals`), relays stdin/stdout over one stream
(`forward::carry_on`), then sends `Bye{Done}` (event cause `closed`) and
waits up to `session.shutdown_flush_ms` for it to leave. Both exit with
`stdio::Exit`: 0 clean, 1 other, 2 usage, 3 `not_allowed`, 4
`dial_failed`/`dial_timeout`, 5 no tunnel (no session within the wait, or
the one-off's setup failed), 6 tunnel down mid-stream, 7 no control socket
or permission denied, 8 control protocol error, 9 `old_peer`; stderr names the cause, and
logs go to stderr for both. 0 means neither end reported a failure, not
that the peer's endpoint read the last bytes: a relay whose local socket
fails closes its stream with cause `io_error` (sent even after its
half-close, so the other relay's writes fail instead of waiting for credit),
and that reaches the caller as exit 1 only while its stream is still open.
A relay (`forward::relay`) whose session goes down reads the stream's
failure as an EOF, so the local socket gets every byte the peer sent before
and then EOF (a copy that reads an error drops what it holds), with cause
`tunnel_down`; from then on its writes toward the peer wait rather than fail,
and it gives the local side `forward.down_drain_ms` to take them. `tests/stdio.rs` runs the binary on real pipes
against the in-process stack (and the serve/connect binaries once);
`tests/control_umask.rs` checks the mode under umasks 0, 022 and 077.

**Lifecycle events** (`src/events.rs`). Every session attempt emits
`session_up` once admitted and exactly one `session_down` (a `Lifecycle`
dropped unended emits `stopped`); forward listeners emit `forward_bound` /
`forward_unbound` for the process (`session` null) and, on a server whose
forward cannot be bound, `forward_bind_failed` (cause `forward_failed`, the
reason naming the path and its owner); forwarded streams `stream_open` /
`stream_closed` with the bytes they moved, the listening side's
`stream_closed` carrying the cause the peer refused the stream with. Each is one JSON line on stderr, every field always
present, schema `culvert.event.v1`; a line stderr cannot take is lost, never
a panic (`Events::to` picks another writer: the test fixtures discard the
lines through `stack::quiet` and read events by subscribing). With
`events.otlp.endpoint` set, `Events::exporting` runs the main future of
`serve::run` / `connect::run` and POSTs the events beside it as OTLP/HTTP
JSON log records, through a bounded queue that drops rather than waits,
retrying a failed POST with a doubling delay up to `events.otlp.retry_max_ms`;
when the main future returns it sends what is still held, for at most
`events.otlp.timeout_ms`. Relays hold a `mux::DownWatch`, never the `Mux`,
so dropping a session takes its tunnel down. A session's
cause is typed where it arises: `mux::Down` (peer closed, silent, decrypt,
transport), `transport::LinkEnd` (the reliable pumps record session gone,
expired, an oversized sse event in a slot the channel halves
report), `proto::Bye`,
`session::{HandshakeTimeout, NoVerdict}`, `hello::ProtocolMismatch`;
`events::Cause::of_error` walks an error's chain for them; a stream's
refusal is `mux::Refused`, its cause read back from `Close.error`. Tests subscribe
with `SessionConfig.events.subscribe()` and await events (`tests/events.rs`,
one per cause; `tests/otlp*.rs` against a mock collector;
`tests/process_events.rs` runs the binary for its stderr lines and export).

**Admission** (`serve.rs`). Every authenticated session is the one pinned
peer, and the server keeps one **main** session for it, which alone binds
forwards (on both ends). A new main session is judged against the live one
(`serve::judge`): no live one, admitted; the same client `instance`
reconnecting, or a live one unheard (no inbound frame) for
`mux.dead_peer_timeout_ms`, **superseded**; the newcomer asked `take_over`,
the live one is **taken over**; otherwise the newcomer is **refused**. The
server's listeners stay bound across the change: the newcomer is admitted
at once and new connections go to it, while the replaced session's client
is told why within `session.takeover_timeout_ms`. A side client
reads the server's handshake payload before sending its own and stops there
if the server lacks `admission`. The typed cause at each of
these points is `proto::Bye { cause, reason }`, logged with a `cause` field.
A client the server hangs up on before any verdict (it does not pin the
client's key) ends as `peer_closed` over either transport, the reason naming
the client's public key and the server's `--peer-pub` to check; any other
end before the verdict (a broken link, a decrypt error) keeps its own cause
and names no keys.
A client whose server takes part in admission waits for the verdict
(`Admitted`, or `Bye` as an error) before `run` binds anything: binding a
unix forward unlinks the path first, so a refused newcomer on the
incumbent's host would otherwise cut its listener off. `connect::dial_loop`
logs a refusal once per `session.refusal_log_interval_ms` and redials with
its backoff; taken over, it releases its listeners, waits
`reconnect.bumped_backoff_ms` and stops asking to take over. **Side** sessions (`SessionConfig::role`) skip the slot,
bind no forwards on either end and still dial through the peer's
`--allow-dial`. A peer without `admission` in its record gets no admission
frames: an older newcomer is refused by closing it, an older incumbent is
ended without a reason (it never pings, so the unheard rule is what keeps
an idle one from holding the slot forever).

## Configuration

Every networking constant (intervals, timeouts, backoffs, buffer and window
sizes, channel capacities) lives in one typed struct, `config::Config`
(`src/config.rs`), and is passed down explicitly: `SessionConfig.tuning` on
the session path, `&Config` to the transport constructors and routers,
`MuxConfig` to `Mux::start`, `ReliableConfig` to the reliable layer. There is
no global config, so a test can run several differently configured instances
in one process; each `SessionConfig` also owns its forward `Metrics`, whose
telemetry logger `serve::run` / `connect::run` drive with that instance's
`[telemetry]`. Do not add a literal for a networking value anywhere else:
add a key.

- **File.** `culvert serve` and `culvert connect` take `--config <path>`, a
  TOML file that overrides any subset of keys; with no file the compiled-in
  defaults apply, and they equal the shipped behaviour. Sections follow the
  layers: `[transport]`, `[transport.ws]`, `[transport.sse]`, `[reliable]`, `[mux]`,
  `[session]`, `[reconnect]`, `[forward]`, `[forward.probe]`, `[telemetry]`,
  `[events.otlp]`, `[control]`. Values are
  plain numbers whose unit is in the key name (`keepalive_interval_ms`,
  `max_chunk_bytes`); there is no duration or size syntax. Forward specs,
  `--allow-dial`, keys, `--listen` and `--transport` stay CLI flags; the
  control socket's path and group are keys, so `culvert stdio --config`
  finds the socket in the daemon's own file.
- **Checks.** Unknown keys and wrongly typed values are rejected with the
  dotted key path (`serde(deny_unknown_fields)` +
  `serde_path_to_error`). `Config::validate` holds the semantic checks, each
  error naming every key involved (e.g. `mux.dead_peer_timeout_ms` must exceed
  2 x `mux.keepalive_interval_ms`). Warnings: a keepalive at or
  above the proxy's ~10 s cutoff, a resend buffer below four windows of a
  peer on the defaults (busy streams then share it, each moving less than a
  window per round trip), and a peer-coupled value a peer on the defaults
  cannot meet.
- **Peer coupling.** No key has to be equal on both ends, but some are
  constrained by the peer's values. The handshake carries the receive window
  (the peer sends against it); nothing else is carried or checked: this side's `mux.keepalive_interval_ms` must stay under half the
  peer's `mux.dead_peer_timeout_ms` (and vice versa), and the server's
  `reliable.session_grace_ms` must exceed the client's
  `reliable.redial_backoff_max_ms`, and `reliable.max_unacked_bytes` should
  hold several of the peer's `transport.sse.receive_window_bytes` windows. The schema states each such constraint
  (`x-culvert-peer-coupled`); every other key says each side may set its own.
- **Schema.** `schema/culvert-config.schema.json` is generated from the Rust
  types by `schemars`: each key's doc comment, its default and its peer
  coupling. A unit test fails when the committed file drifts; after changing
  a key run `cargo run -- config schema > schema/culvert-config.schema.json`.
- **Subcommands.** `culvert config schema` prints the schema; `culvert config
  defaults` prints every key at its default, headed by `#:schema
  ./culvert-config.schema.json` so editors check against the schema written
  next to the file by the same binary (a schema from `main` may know keys an
  older binary rejects). The output loads back unchanged through `--config`,
  but it is a reference: a deployed file should hold only the keys it
  changes, or it pins today's defaults across later upgrades.

## Milestone status

All milestones through 0.3.0 and the liveness work landed. `cargo build` +
`cargo test` + `cargo clippy --all-targets` are clean, and a live
loopback — real `serve` + `connect` over localhost, forwarding a Unix socket to
an echo server, 300 KiB (> the sse receive window) — round-trips byte-intact.

- **M1** — scaffold, `keygen`, Noise secure-channel core.
- **M2** — HTTP SSE/POST transport; Noise runs end-to-end over real HTTP.
  Validated live through nginx (`culvert.cwa.lv`): keepalives stream unbuffered.
- **M3** — Frame postcard codec + mux with credit-based backpressure and
  TCP-style half-close (odd/even stream ids; the sender blocks on a credit
  semaphore, the receiver replenishes via `Credit` frames as it drains to the
  local socket).
- **M4** — forwarder (`bind`/`accept`/`dial` + `copy_bidirectional`) wired into
  `serve`/`connect`; Unix-socket integration test through the whole stack.
- **0.2.0** — reconnect/resume + the mux head-of-line fix (see git history).
- **0.3.0** — the `ws` transport (`src/transport/ws.rs`): a real full-duplex
  `Transport` over `tokio-tungstenite`, with an HTTP `CONNECT` proxy tunnel +
  cell-CA-bundle TLS on the client side, mirroring `http`'s proxy handling.
  `culvert connect --transport {auto,ws,sse}` (default `auto`) tries `ws`
  first and falls back to the SSE/POST `http` transport; `culvert serve` runs
  `/ws` alongside `/poll`+`/push`. **Deploy note:** nginx needs WS-upgrade
  headers (`Upgrade`/`Connection: upgrade`) on the culvert location to carry
  `/ws` through in production — see `deploy/nginx-culvert.conf`.
- **Liveness** — mux `Ping` + dead-peer deadline on both sides (armed by the
  handshake's liveness bit), failing every stream when the mux goes down, a handshake
  deadline, one main server session per peer key (see Admission), and
`410 Gone` for an
  unresumable SSE `sid`. `tests/liveness.rs`
  drives the real stack through the fault proxy (see Test tools).

Known gaps before production-hardening (none block a first real run):
- **Flow control toward older builds**: a peer that advertises no window
  is credited on every read and its inbound queue is not bounded (it never
  read our window, so it cannot be held to it).
- **Memory grows with the window**: a stream whose local reader stalls
  holds up to its window (2 MiB over ws) in the receiver's queue.
- **Dead-peer detection needs both ends current**: pre-liveness builds (up to
  13a38ed, including the cell's b394fb3 client) send no liveness bit and no mux
  `Ping`, so neither side arms a deadline against them. Mixed versions keep
  working, just without detection.
- **Pre-liveness SSE clients cannot recover from a server restart**: they retry
  the `410 Gone` resume forever instead of starting a new session (before, the
  resume was accepted and wedged). Production uses `--transport ws`, whose
  drop ends the session and reconnects.

## Deployment (reference)

`chost` runs two system units, `culvert-8787` and `culvert-8788` (`culvert serve
--listen 0.0.0.0:<port> --base-path /`), as the dedicated `culvert` system
user, from root-owned binaries at `/usr/local/lib/culvert/culvert-<sha>` with
keys in `/etc/culvert`; nginx
on a different host reverse-proxies `https://culvert.cwa.lv/` (wildcard `*.cwa.lv`
cert, CNAME → `home.cwa.lv`) to it, with `proxy_buffering off` + HTTP/1.1 (see
`deploy/nginx-culvert.conf`). The cell runs `culvert connect https://culvert.cwa.lv/`.

**Rollout.** The wire interoperates either way round: a new server with an
older client, or a new client with an older server (checked live against
13a38ed and b394fb3 over both transports, and the versioned handshake
against 13a38ed and dd24759 over both); the older side just gets no
dead-peer detection, and the newer one logs that its peer predates
versioning. From the versioned handshake on, a protocol mismatch is refused
with a log line naming both protocols and builds on each side, and
`/version` tells which build a server runs. The cell's command line does not carry over: the dial
allowlist is deny-by-default and b394fb3 predates it, so the cell unit passes
no `--allow-dial`, and any newer client refuses every dial the server asks for
until it does. Add `--allow-dial` for each endpoint the server's forwards
target (today `unix:/tmp/muse-echo.sock`, for 8787's
`unix:/tmp/chost-probe.sock => peer:unix:/tmp/muse-echo.sock`) in the same
change that replaces the binary.

**One main session.** A server with admission no longer lets a newer
session displace a live one (dd24759 through 3127b40 did). On one host, stop
the old client before starting the new one: an older client binds its
forwards, unlinking each unix listen path first, as soon as its handshake
ends and before the server hangs up on it, so an older client left to be
refused takes the new client's unix sockets from it on every redial.
`--take-over` (only clients with admission have it) is for an incumbent on
another host or one with admission. An older incumbent holds the slot only
while it moves traffic. Put `--take-over` in a unit only in the same change
that installs a binary that has it; on a rollback take it out, and the
`session.take_over`, `session.refusal_log_interval_ms` and
`reconnect.bumped_backoff_ms` keys, which older builds reject in a config
file.

**Events.** Every build from the lifecycle events on writes JSON event
lines to stderr beside the stdout log; a line reader of the journal that
wants only the old lines should match them as before, not take every line.
No old line changed its words or its level: each gained fields after its
message, and the client's drop line now says why after its old text
(`culvert connect: tunnel dropped: transport closed cause=peer_closed
transport="ws" session=… lived_s=…`; `session ended:` and `session failed:`
likewise). The server's `session from … ended` gained `: <why>` and the same
fields, at INFO unless the cause points at a fault (decrypt, transport,
forwarder). The per-forward `telemetry:` line gained a last field,
`rtt_ms=`, after `forward=`. Muse's line exporter on the cell (it tails
`culvert-client.log`) keeps working if it matches these lines by their words
rather than whole; ask that it be checked before the client rollout, and,
where the cell's unit sends stderr into that log too, that it skip the JSON
lines (they start with `{`) or ship them as events. `[events.otlp]` keys are rejected by older builds in a
config file: take them out on a rollback. The cell reaches chost's collector
only through its own `4318` forward, so exporting there makes every retry
during a collector outage a failed dial on chost (with
`events.otlp.retry_max_ms` at its 60 s default, about one a minute once
backed off); leave the cell's export off and let the line exporter ship the
JSON lines unless that is wanted.

**Listeners, shutdown and keys.** From the process-level listeners on:
a forward's listener is bound by the first admitted main session and stays
bound until the process stops, on both sides, so a local client that
connects to a forward while the tunnel is down waits up to
`forward.session_wait_ms` (30 s) and then gets EOF, where it used to get
`ECONNREFUSED`: on chost for the serve-declared forwards, and once the cell
is upgraded for its own (`tcp:127.0.0.1:3000`, `tcp:127.0.0.1:4318`,
`unix:/tmp/to-chost-sink.sock`). Neither a socket file existing (as for
`/tmp/chost-probe.sock`, which project-aop's `docs/culvert/architecture.md`
still gives as the sign the cell tunnel is up) nor a connect succeeding says
the tunnel is up any more: a health check has to make a request and get a
reply, and one bounded by less than `forward.session_wait_ms` reads an
outage as a timeout or an empty reply, not a refusal. A serve-declared forward that cannot be bound (a stale
socket another user owns in sticky `/tmp`, say) is logged and emitted as
`forward_bind_failed` with the path and its owner, and no longer ends the
session; remove what is in the way and the next session binds it. A client
forward that cannot be bound makes `connect` exit non-zero instead of
redialing forever, so a unit with `Restart=` restarts it. SIGTERM (a
`systemctl stop` or restart) now drains for up to
`session.shutdown_drain_ms` plus `session.shutdown_flush_ms` (7 s at the
defaults, under systemd's 90 s stop timeout) and exits 0. While one side
drains, the other sends it no new connections: the first it opens there is
refused with cause `shutdown`, and that and every later one wait for the
next session. A peer from before this build does neither: it takes the
refusal as an EOF and opens each new connection on the draining session, so
while the cell runs b394fb3 every chost restart fails the cell's new
connections for the whole drain on top of the reconnect gap; set a small
`session.shutdown_drain_ms` on serve until the cell is upgraded. A peer with
admission but from before this build cannot decode `Bye{Shutdown}` or the
refusal's cause: it drops the frame (warned once), records `peer_closed` as
before, and ignores `Close.error`. Event readers: `forward_bound` /
`forward_unbound` carry `session: null` now, and `forward_bind_failed` and
the causes `shutdown` and `dial_timeout` are new. `culvert keygen` still
replaces an existing pair, now by renaming files written in full and created
owner-only over it, and a key file that does not decode to
32 bytes stops `serve`/`connect` at start. The `forward.dial_timeout_ms`,
`forward.session_wait_ms`, `forward.bind_retry_ms`, `forward.replay_bytes`,
`session.shutdown_drain_ms` and `session.shutdown_flush_ms` keys are rejected by older builds in a config
file.

**Stdio streams.** `culvert stdio` replaces a declared forward plus `nc -U`
for per-call streams such as the ACP proxy's redials: on chost, give the
serve unit whose tunnel reaches the cell a `[control]` section (`socket` in
a `RuntimeDirectory=` of that unit's own, e.g. `RuntimeDirectory=culvert-8787`
and `/run/culvert-8787/control.sock`, and `group = "culvert"`, which `cwa`
is in). Never give two units one path: the second exits at start because
another process listens on it, and under `Restart=` crash-loops; a
`RuntimeDirectory=` shared by two units is removed when either stops. The
proxy runs `culvert stdio --socket <path> peer:unix:<acp-cell socket>`, and
the cell's `connect` must list that socket in `--allow-dial`. Either order
is safe: a stdio stream goes only over a peer of this build or later (its
handshake record has `refusals`), so while the cell runs b394fb3, which
polices no dials and reports no refusals, every request fails with
`old_peer` (exit 9) and the cell is never asked to dial; streams start once
the cell runs this build. Against an older peer, codes 3 and 4 could not be
told from a clean empty stream, which is why it is refused. The control socket reaches every endpoint the
peer allows, so keep the cell's allowlist to what the tunnel is for.
`connect --stdio` refuses a server from before this build (exit 9). The `Bye` cause
`done` that ends a one-off reaches only servers with admission.
Whenever a session ends, a forwarded socket whose local reader is slow now
gets up to `forward.down_drain_ms` (2 s) for the peer's last bytes, and then
EOF, before it closes; a local client still writing then no longer cuts that
short. A forwarded connection whose local socket fails now ends the stream
with cause `io_error` on both sides, where the other side's relay used to see
an EOF and could wait on credit indefinitely; an older peer ignores the
cause and takes it as the EOF it was. Event readers: a stdio stream's events carry `listen: "stdio"`, and
a process with a control socket logs one more `telemetry:` line, `forward=stdio`, for all its
stdio streams together. The
`[control]` keys and `forward.down_drain_ms` are rejected by older builds in
a config file: take them out on a rollback.

**SSE uploads and windows.** A server from this build on answers `/poll`
with `culvert-push-batch` and reads a `/push` body as segments back to back;
a client from this build on batches only toward a server that sent the
header, so either side may be upgraded first (an older server reads only
the first segment of a body, and never sees more than one). The sse window
each side advertises is 2 MiB (was 256 KiB): an older client advertising
256 KiB keeps getting that, and toward an older server (6f7cc37, which
starves inbound segments behind a busy down stream and answers `/push` with
`503`) a client of this build posts again on the same link instead of
redialing; 16 parallel 10 MB GETs pass 5 of 5 over sse in both mixed
pairings. A client from before still redials on every `503`, which a server
of this build gives only once 64 bodies are queued. A server's memory grows
with the window it advertises: under 16 parallel uploads serve peaked at
73 MB (36 MB at 256 KiB). `transport.sse.push_retry_ms` is rejected by
older builds in a config file: take it out on a rollback. `/push` bodies
now grow up to `transport.max_message_bytes` (128 KiB by default; one
segment, ~64 KiB, before), so every proxy in front of serve must accept
bodies that large: `deploy/nginx-culvert.conf` sets `client_max_body_size
1m` (nginx's default) and raising `transport.max_message_bytes` past it
needs the proxy raised too; a client whose batch a proxy refuses with `413`
posts one segment per body on that link instead of failing.
On an sse client whose key the server does not pin, the `session_down`
cause is now `peer_closed` (was `session_gone`). A side whose resend buffer
reaches `reliable.max_unacked_bytes` now waits for acks instead of closing
the session, so `resend_overflow` no longer occurs: with the 2 MiB window an
older peer still closes once about 31 busy streams lose the link for a
moment (40 parallel 8 MB GETs across a 150 ms `/poll` gap: this build 40 of
40, e25c229 0 of 40). A `reliable.max_unacked_bytes` below one encrypted
`mux.unadvertised_window_bytes` window is now accepted; older builds reject
it in a config file.

**`--config`** exists only from this build on; an older binary exits with
"unexpected argument '--config'". Add it to a unit in the same change that
installs a binary that has it, and take it out again on a rollback. The
`CULVERT_*` environment knobs are gone and now silently ignored; their
replacements, in milliseconds where they were seconds:
`CULVERT_RECONNECT=0` -> `[reconnect] enabled = false`; `CULVERT_PROBE=0` ->
`[forward.probe] enabled = false`; `CULVERT_PROBE_IDLE_SECS`,
`_INTERVAL_SECS`, `_TIMEOUT_SECS` -> `[forward.probe] idle_ms`,
`interval_ms`, `timeout_ms`; `CULVERT_TELEMETRY_SECS` -> `[telemetry]
interval_ms`, with `enabled = false` in place of `0`.

**Release build.** Build the binary to deploy from a git archive of the
commit, outside any project-aop workweave: a weave's root `Cargo.toml`
claims this crate as a workspace member, so `cargo build` run there resolves
through the weave's own lockfile instead of this crate's committed
`Cargo.lock`. `mktemp -d` a scratch directory outside the weave, `git
archive <commit> | tar -x -C <dir>`, then `CULVERT_BUILD=<commit> cargo build
--release --locked` there; outside a weave the extracted crate is already a
standalone package. `--locked` fails loudly if `Cargo.lock` has drifted from
`Cargo.toml` instead of silently re-resolving to whatever crates.io carries
that day. If it does, re-resolve where the tests run: in a project-aop
workweave, `cargo build` and `cargo test` resolve through the weave's
workspace lockfile (`projects/project-aop/Cargo.lock`) and never touch this
crate's, so copy that file over this crate's `Cargo.lock` once the tests
pass, commit it, and confirm the `--locked` archive build. Don't hand-patch
individual entries; that is how it drifted last time.

**Build id.** A binary built outside a git checkout of this repo (from an
extracted archive, say) reports build `unknown` unless `CULVERT_BUILD` is set
at build time; set it to the commit for any such build that is deployed —
the release-build recipe above does this.

**Who applies what.** The chost half needs root, because the units are system
units running as the `culvert` user from root-owned paths: install
`/usr/local/lib/culvert/culvert-<sha>`, point both units' `ExecStart` at it,
`systemctl daemon-reload`, restart both. The cell half (the client binary and
its unit's `--allow-dial`) is Muse's to apply on the cell VM.
