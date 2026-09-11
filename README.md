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

1. **Transport** — moves opaque messages across the egress proxy (SSE down +
   POST up; honors `https_proxy` and the cell CA bundle). *[M2]*
2. **Secure channel** — `Noise_XK_25519_ChaChaPoly_BLAKE2s`: each side pins the
   other's static public key (mutual auth) with ephemeral forward secrecy. The
   proxies see only ciphertext. *[M1 ✓]*
3. **Mux** — per-stream `Open / Data / Credit / Close` + `Ping` keepalive (~8s),
   with credit-based backpressure. *[M3]*
4. **Forwarder** — binds listeners, maps each connection to a stream, dials the
   target endpoint on the peer. *[M4]*

## Usage

```sh
# one-time: mint a keypair on each side, then exchange the .pub files
culvert keygen -o server        # -> server.key (0600), server.pub
culvert keygen -o client        # -> client.key (0600), client.pub

# this box (behind nginx; see deploy/nginx-culvert.conf):
culvert serve --listen 127.0.0.1:8787 --base-path /culvert \
  --our-key server.key --peer-pub client.pub \
  --forward 'unix:/tmp/hatch-daemon.sock => peer:unix:/run/hatch/daemon/http-api.sock'

# in the cell (picks up https_proxy from the environment):
culvert connect https://YOUR.DOMAIN/culvert \
  --our-key client.key --peer-pub server.pub
```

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

## Status

**M4 (current):** the full stack is wired end to end — `serve` and `connect`
complete the Noise handshake over the real HTTP (SSE-down/POST-up) transport,
start a stream multiplexer with credit-based backpressure over the secure
channel, and run the socket forwarder (bind/accept locally + open a mux
stream, or accept a peer `Open` + dial locally), relaying with
`copy_bidirectional`. An integration test drives a client-side Unix socket
through HTTP + Noise + mux + forwarder to a server-side echo Unix socket and
back, exercising credit replenishment on a payload several times
`INITIAL_CREDIT`. `cargo test` covers the crypto spine, the HTTP transport,
the mux (including concurrent streams and backpressure), the forward-spec
parser, and this end-to-end path.

Remaining before this is production-ready: a proxy simulator exercising the
~10s silence-kill + nginx-buffering shape from the README's topology (the
`Ping` keepalive frame is defined but not yet actively driven by the mux —
today's ~8s SSE keepalive comment is what keeps the held GET alive), and
hardening around reconnect/retry when the HTTP transport drops mid-session.
