# IPX relay test suite

Tests for the bridging design in [BRIDGING.md](BRIDGING.md) and the trunk
authentication in [SECURITY.md](SECURITY.md). They are driven by a synthetic IPX
packet injector (`tests/ipxinject`) and POSIX `sh` harness scripts. The injector
is a maintained C tool that shares the on-wire structs with the relay; there is
no Python.

```
make check
```

builds the relay and `tests/ipxinject`, then runs suites A through D, reporting
pass or fail per case. Each script binds the relay to `127.0.0.1` on a high port
to avoid the privileged default and to keep concurrent runs isolated.

## Tooling

The on-wire types (`struct ipx_addr`, `struct ipx_header`, the `is_ipx_null` and
`is_ipx_bcst` helpers) live in `ipx.h`, included by both the relay and the
injector so the two cannot drift.

### ipxinject

A UDP program that crafts raw IPX-over-UDP frames, sends them to a relay, and
decodes the replies. Its role is set by how it is invoked rather than by a mode
flag:

- Client role behaves like a DOSBox node. It registers (destination = null,
  length 30, source = null), records the node address the relay assigns from its
  source IP:port, and from then on sends data frames carrying that node as the
  source. A later frame with the wrong source is rejected by `find_client`.
- Trunk role impersonates a peer relay. Binding the source port the target relay
  lists in `--peer` (`-b PORT`) makes `find_trunk` accept it, so the injector can
  forge arbitrary source nodes and hop counts. This makes split-horizon, TTL, and
  dedup behavior testable without standing up extra real relays.
- Authenticated trunk role adds `-k FILE`: the injector wraps each frame in the
  SipHash-2-4 envelope under the shared key, and can corrupt the MAC or replay a
  frame to exercise the auth and replay-window paths.

Invocation: `-s host:port` targets the relay, `-b PORT` binds a fixed source
port, `-t SECONDS` sets a receive timeout so `expect-timeout` cases terminate,
`-k FILE` enables authenticated-trunk wrapping.

Commands are read line by line from stdin so cases are scriptable from `sh`:
`register`, `src NODE`, `tc N`, `send DST PAYLOAD`, `bcast PAYLOAD`, `recv`,
`expect PATTERN`, `expect-timeout`, and `echo TEXT`. Raw overrides forge
malformed or hostile frames and persist once set: `cksum`, `hlen` (IPX length
field), `wirelen` (bytes actually sent), `dstnet`, `srcnet`, `badmac` (corrupt
the envelope MAC), and `resend` (retransmit the last frame verbatim, for replay
tests). Every received frame prints as a stable one-line decode (source and
destination node, transport control, length, socket) so assertions are plain
greps.

### Harness

`tests/lib.sh` provides the shared helpers; one script per suite (`test-a.sh`
through `test-d.sh`) starts relay processes in the foreground, drives
`ipxinject` with scripted input, and greps the decode output to assert pass or
fail.

Transport control is zeroed before a frame is handed to a local client, so a
client always sees `tc=0`; the field is purely an inter-relay loop counter. The
assertions in suites B and C depend on this.

## Test matrix

### A. Single-relay regression (client role, one relay)

Proves the bridging refactor did not change the original single-segment
behavior.

- A1 Register one client; the ack names the synthesized node (its IP:port) with
  the sockets echoed correctly.
- A2 Two clients; unicast c1->c2 reaches c2 only, frame intact.
- A3 Broadcast from c1 reaches every other client but not c1 (split horizon).
- A4 A data frame from a source that never registered is dropped.
- A5 Malformed frames are each dropped at the validation guards: bad checksum,
  length below 30, length past the datagram, nonzero network number. The sender
  is a registered client (a well-formed broadcast would reach the receiver, per
  A3), so a timeout proves the override caused the drop.
- A6 A client idle past `--timeout` is reaped: a later unicast to it is not
  delivered and re-registration is required.

### B. Two-relay point-to-point (two real relays, one trunk)

Real end-to-end delivery: relay A and relay B each list the other as `--peer`.

- B1 Broadcast cA-> reaches cB exactly once and sees `tc=0`.
- B2 Bidirectional unicast. cA->cB exercises the cold-FDB flood path; the
  reverse cB->cA exercises the learned-FDB path. Both arrive.

### C. Forwarding precision and loop safety (trunk-role injection)

One real relay R with two configured peers P1 and P2, both played by the
injector in trunk role, forging source nodes and hop counts so forwarding is
deterministic without timing games.

- C-SH Split horizon: a broadcast injected on P1 reaches the local client and
  P2 but is never echoed back to P1.
- C-FDB FDB precision: after R learns remote node X via P1, a reply to X is sent
  to P1 only, never flooded to P2.
- C1 TTL decrement: a broadcast injected with `tc=0` is forwarded to P2 with
  `tc=1` and delivered to the local client with `tc=0`.
- C2 TTL drop: a broadcast injected with `tc=16` is not forwarded to P2 but is
  still delivered to the local client (the hop count gates only inter-relay
  hops).
- C-AGE A learned FDB entry is aged out after the timeout: once node X is
  forgotten, unicast to it floods again rather than going to its old trunk.
- C3 Triangle: three relays A-B-C in a cycle with `--dedup`, one broadcast from
  a client on A. The clients on B and C each receive exactly one copy. Without
  dedup the broadcast amplifies around the cycle and a second copy arrives.

### D. Authenticated trunks (`--secret-file`)

One relay R with a shared secret and one peer P1, played by the injector in
authenticated trunk role. A local client cL stays a plain, unauthenticated
DOSBox-style node, proving auth applies only to trunks.

- D1 A frame with a valid MAC from the peer is accepted and delivered to the
  local client.
- D2 A frame with a corrupted MAC from the peer source is dropped.
- D3 A raw, unwrapped frame from the peer source is dropped in auth mode.
- D4 A replayed (byte-identical) trunk frame is dropped; the client receives the
  original once and nothing more.

## Topology requirements

| Suite     | Real relays | Roles used         |
|-----------|-------------|--------------------|
| A         | 1           | client             |
| B         | 2           | client             |
| C-SH/FDB  | 1           | client + 2 trunks  |
| C1/C2/AGE | 1           | client + 2 trunks  |
| C3        | 3           | client + trunk     |
| D         | 1           | client + auth trunk |

## Running against the Windows build under Wine

The same suites exercise the Windows (`mingw-w64`) build under Wine. The relay
launcher in `lib.sh` is overridable; the injector stays the native POSIX binary
and reaches the relay over loopback, because Wine binds the relay's sockets on
the real host loopback. Only the relay crosses to Windows.

```
make win64                                  # build ipxrelay.exe
wineserver -p                               # keep wineserver warm
WINEDEBUG=-all IPXRELAY_LAUNCH=wine \
    IPXRELAY_BIN=$PWD/ipxrelay.exe RELAY_SETTLE=3 make check
```

- `IPXRELAY_LAUNCH` is a command prefix (empty for native, `wine` here).
- `IPXRELAY_BIN` is the relay binary (`ipxrelay.exe` under Wine).
- `RELAY_SETTLE` is the wait after launching a relay before driving it.

All four suites, including the authenticated-trunk suite D, pass under Wine.

### Notes on the Wine path

- Keep wineserver persistent with `wineserver -p`. Otherwise it idle-exits
  during the build step, and the first relay then pays a cold start that
  outlasts a short `RELAY_SETTLE` and flakes A1. With a warm server,
  `RELAY_SETTLE=3` is reliable; native runs use the 0.3 s default.
- The harness kills the tracked launcher PID rather than matching by name.
  Killing the launcher also stops the relay it started, because the Wine
  `start.exe` wrapper and the `ipxrelay.exe` process go down together, so
  `stop_relays` needs no `pkill`. A `pkill -f ipxrelay.exe` is actively harmful:
  the harness command line contains `ipxrelay.exe` (via `IPXRELAY_BIN=`), so it
  would match and kill the parent shell.
- The Windows port needs three things, now in the tree: a bundled
  `lib/sysexits.h`, a `WSAStartup` call, and `SO_RCVTIMEO` set as a `DWORD` of
  milliseconds rather than a `struct timeval`.
- `make check` stops at the first failing suite (a failure exits non-zero), so a
  flake in A hides B through D. Run one suite directly, for example
  `sh tests/test-c.sh`, when iterating.
