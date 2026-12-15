# SOCKS5 loopback lab host

`socks_loopback.c` is the SOCKS5 entry point of an executable Linux integration
fixture; `loopback_host.c` supplies the shared listener, dial and relay machinery
also used by [the VLESS entry point](vless_loopback.md). It joins the
bounded SOCKS5 handshake codec in the sibling `steer-protocols` checkout to the
experimental host buffers, operations and stream service, using Steer's existing
`src/daemon/loop.c`. It is not production Steer integration, a loaded provider,
a stable ABI or a supported SOCKS server package.

The host owns loopback accept. `route_stream` and `datagram_routes` select a
prepared backend only after evaluating immutable policy. The standalone lab's
`direct` allows its selected backend (native by default, SOCKS when explicitly
configured below); `block` denies it. There is no fallback to native on a SOCKS
failure. The lab does not import Steer's legacy routing configuration. The
codec has no sockets; the Linux adapters use the existing owner loop, with no
per-flow thread. A two-thread bounded resolver serves native UDP domain targets.
Generation 1 and inbound `lab-socks` are supplied by the host. Successful
USERPASS verification maps to host-issued `lab-socks-user`; NOAUTH has an empty
principal. Raw credentials and peer-supplied identity never enter route metadata.
The route services see the original destination before native resolution or remote DNS.

## Source-linked instance lifecycle

The standalone fixture and the managed prototype now use a separate in-process
SOCKS instance per listener and generation. Preparation snapshots listener
identity and auth policy into generation-owned storage without opening sockets.
The host activates it at publication and quiesces the old instance even when
the listener socket is reused. A TCP session keeps its instance from accept
through the final IO/route operation release, including a handshake already in
progress at publication. The host destroys the retired generation only after
its sessions release those pins. Existing handshake/connect/idle timeouts and
shutdown cancellation are unchanged.

After a valid CONNECT the host takes a `steer_pv1_flow_metadata` record built
from the instance to the existing route service. The instance supplies immutable
generation and inbound identity; the host verifier determines principal, and
the requested destination reaches policy before resolution or dial. Neither
the host nor the relay is duplicated. This is an internal, source-linked
lifecycle, not the draft async provider entrypoint or a separate package.

The managed loopback test checks simultaneous anonymous and authenticated
instances, listener reuse with reordered config, a pending old handshake and
half-close across direct-to-block Apply, and retirement over more commits than
there are generation slots.

## Run

From the hub root in Linux, with the sibling SDK and protocols checkouts:

```sh
make -C steer/experimental/provider all
steer/experimental/provider/build/socks-loopback direct 127.0.0.1 0
```

Syntax: `socks-loopback direct|block [127.0.0.1|::1] [port]`. The default address
is `127.0.0.1`, default port is zero. Stdout prints `PORT <actual-port>` after
successful binding. Other bind addresses are rejected. `direct` may connect to
any numeric IPv4/IPv6 target supplied by the local client; it is not restricted
to loopback destinations. Only use this disposable fixture in a controlled lab.
SIGTERM/SIGINT stop admission, close active streams and pending connects, drain
deferred terminal callbacks, release operation handles, then destroy the stream
and buffer services before exiting.

NOAUTH is the default. Set both `STEER_LAB_USER` and `STEER_LAB_PASSWORD` in the
child environment to require USERPASS. Both must be 1..255 bytes; missing/empty
partners fail startup. There is no fallback to NOAUTH. Credentials are never
printed; these are plaintext SOCKS lab credentials, not an authentication
database or constant-time production verifier. Environment credentials remain
owned by the process; the codec/adapter clear parsed and staged credentials.

To select the SOCKS outbound binding for both TCP and UDP, set
`STEER_LAB_SOCKS_UPSTREAM` (numeric IPv4/IPv6 address) and
`STEER_LAB_SOCKS_UPSTREAM_PORT`. Optionally set both
`STEER_LAB_SOCKS_UPSTREAM_USER` and `STEER_LAB_SOCKS_UPSTREAM_PASSWORD`
(1..255 bytes each); the offered method is then USERPASS only. The bootstrap
TCP connection dials this trusted configured endpoint, never the requested
application destination. Each routed UDP target uses a separate upstream
UDP ASSOCIATE and monitors its TCP control. Numeric relay BND.ADDR is required;
an unspecified address uses the upstream TCP peer. Domain *targets* are
forwarded to upstream without local resolution. `STEER_LAB_SOCKS_UDP_IDLE_MS`
(25..30000) can shorten the default 30 s inactivity timeout in this CLI.
Set `STEER_LAB_SOCKS_STATS=1` to emit drop counters at normal CLI shutdown.

## Bounds and behavior

- At most 32 clients, 64 adopted streams, 64 live stream operations and 32
  independent route operations, including terminal unreleased handles.
- Exactly two host buffers of 16 KiB per admitted client. One direction alternates
  read/write on one buffer, preserving backpressure. Handshake input and pipelined
  payload reuse the downstream-to-upstream buffer. Responses reuse the opposite
  buffer. Fixed codec/host metadata and allocator overhead are additional.
- Full submitted lengths are charged to the stream service's 1 MiB queued-byte
  ceiling. The buffer host separately bounds capacities plus metadata.
- One absolute five-second handshake deadline, a new five-second connect
  deadline and a 30-second relay idle deadline refreshed on IO completion.
  Timeouts close the session; no promise of a timeout reply is made.
- Native standalone CONNECT retains its numeric-only profile (domain: REP 4).
  The configured prototype and SOCKS upstream binding support domain CONNECT.
  Block policy fails with REP 2; connection refusal uses REP 5; BIND is unsupported.
- CONNECT success follows dial (including the upstream handshake) and stream
  adoption. The reply returns a numeric BND when available, otherwise zero.
- UDP ASSOCIATE replies with the actual per-association relay endpoint. It
  accepts only the control peer IP and the supplied client port, or pins the
  port on the first well-formed packet if the client provided zero. An explicit
  nonzero hint IP must match the peer; domain hints aren't supported. Closing
  the TCP control (including FIN) or idle expiry closes the UDP relay, cancels
  pending opens/IO and closes all origins. Packets rejected by policy don't
  refresh idle. No application data is exchanged on the control connection.
- UDP preserves IPv4, IPv6 and domain target identity at policy admission.
  FRAG must be zero; no reassembly. Drop counters distinguish fragments,
  invalid packets/senders, oversized data, policy denials and other bounded
  admission/IO failures. Maximum payload is 16 KiB (including support for zero
  bytes), admitted before per-packet buffers. At most 16 SOCKS associations per
  host, eight simultaneously active targets per association, and one pending
  send and receive per target. The router additionally bounds targets,
  operation counts and queued bytes. Bursts may be dropped under backpressure.
- Fragmented handshakes and coalesced request/payload bytes retain exact consumed
  boundaries. Partial stream writes are resumed. EOF shuts down the destination
  write direction after queued bytes drain, while the opposite direction remains
  readable. Both EOFs finish the session.
- Stream callbacks only record completion and schedule a loop timer. Operation
  handles are released from that timer, after callback return, before resubmission
  or stream release. Shutdown uses the same deferred cleanup path.

## Executed checks

This lab has no TLS, discovery/loader, release packaging, or working daemon
connection. The B2-only configured `steer-linux-v1` host supports native SOCKS UDP;
the linked v3 SOCKS tuple remains stream-only. The upstream
binding is selected only by the standalone lab; it does not add a v3 managed
outbound schema. The old top-level `make -C steer lab-loopback-test` remains
TCP-only. Use the `experimental/provider` Makefile for B2:

```sh
make -C steer/experimental/provider unit-test integration-test lab-loopback-test
make -C steer/experimental/provider lab-socks-xray-test XRAY=/path/to/verified/xray
make -C steer/experimental/provider lab-socks-asan-test XRAY=/path/to/verified/xray
make -C steer-protocols test
```

The B2 integration test exercises data that starts only after the client FIN
for native inbound and SOCKS outbound, then checks UDP addresses/auth/policy,
FRAG, size and admission bounds, both directions of control teardown, idle,
and fd/thread baseline after repeated cycles. A small scripted fault peer is
only used for fragmented/invalid replies and cancellation; it does not stand
in for Xray. The Xray target never downloads anything: use the Xray archive
pinned by `tools/bench/SHA256SUMS` and verify the checksum before extracting.
The checked Xray 26.3.27 and 26.11.9 (release zip SHA2-256
`b651f7e1…5f82`, binary `e87bce58…a66d`) matrices cover TCP byte integrity/EOF
and IPv4/IPv6/domain UDP with and without auth, in either direction. A stricter independent check
(`socks_provider_test.py <host> --xray <binary> --after-fin`) is intentionally
separate: neither Xray 26.3.27 nor 26.11.9 delivers the after-FIN response in this topology.
The native/Steer chain checks do not imply that property for Xray.

### Дополнительная проверка B2 на базе 2.7

`make lab-socks-interop-test XRAY=/path/to/xray SING_BOX=/path/to/sing-box`
проверяет обе пары на loopback. У sing-box DNS для localhost привязан к
127.0.0.1 в тестовом профиле. У обеих реализаций проверяются NOAUTH,
USERPASS, точные байты TCP, EOF, UDP через IPv4, IPv6 и имя. Отдельная
проверка sing-box требует ответ после закрытия отправки клиентом. Один
и тот же сервер отвечает только после FIN в обоих направлениях цепочки
и в контрольном запуске без Steer. Эти три случая входят и в
`lab-socks-asan-test` при заданном `SING_BOX`.
