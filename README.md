# ipxrelay

A small UDP server that emulates an IPX network segment for clients that tunnel
IPX over UDP, such as [DOSBox](https://www.dosbox.com/) in IPX mode. Use it to
play IPX-only DOS games over the internet.

It implements the same IPX-over-UDP scheme described in
[RFC 1234](https://www.rfc-editor.org/rfc/rfc1234.html): an IP network is
presented to the clients as a single flat IPX network (network number zero).
With `--peer`, two or more relays can be bridged into one larger segment.

## Features

- Single flat IPX segment over UDP for DOSBox-style clients, with idle-client
  timeout.
- Bridge multiple relays into one segment with `--peer` (learning-bridge
  forwarding, split horizon).
- Loop safety for redundant/meshed peers: a transport-control hop limit and an
  optional broadcast dedup cache (`--dedup`).
- Authenticated trunks (`--secret-file`): SipHash-2-4 MAC with replay
  protection, so a trunk can run over the open internet without a VPN. Clients
  stay unauthenticated, keeping DOSBox compatibility.

## Building

```
make
```

Builds `ipxrelay`, the server. Windows cross-builds use mingw-w64: `make win32`
(32-bit) or `make win64` (64-bit), producing `ipxrelay.exe`. The Windows build
runs under Wine, where the full test suite passes (see Testing).

The test tool (`tests/ipxinject`) is POSIX-only and not part of the normal
build; `make check` builds and runs it. To exercise the Windows relay, run
`ipxrelay.exe` under Wine and drive it with the native `tests/ipxinject` over
loopback.

## Running

A single segment in the foreground:

```
ipxrelay -F
```

Point your DOSBox clients at the server's address and port (default 213, the
port RFC 1234 assigns to IPX-over-UDP). Each
client registers, is assigned a node address from the UDP endpoint the server
sees, and then exchanges unicast and broadcast IPX frames with the other
registered clients. Clients idle past the timeout are dropped.

Run `ipxrelay --help` for the full option list, or see the
[manual page](ipxrelay.8).

## Bridging two or more segments

`--peer host[:port]` links relays into one flat network by bridging: frames are
forwarded between servers over a trunk link, and every node stays on network
zero. This fits the DOSBox use case, where games discover peers by broadcasting
on the local net and do not speak IPX routing protocols. No IPX routing
(RIP/SAP) is performed.

Bridge two hosts (each names the other and binds its own address so forwarded
frames carry a predictable source):

```
# on host A (192.0.2.1)
ipxrelay -a 192.0.2.1 -r 192.0.2.2

# on host B (192.0.2.2)
ipxrelay -a 192.0.2.2 -r 192.0.2.1
```

The bridge behaves like a learning Ethernet bridge: it learns which trunk a
remote node lives behind, forwards with split horizon, and uses the IPX
transport-control field as a hop count (discarding a frame past 16 hops) to
bound loops. For a mesh with redundant links, `--dedup SECONDS` suppresses
duplicate broadcasts so a broadcast cannot storm around a cycle. Two relays or
any loop-free tree need no dedup.

Bridge relays, do not layer them. A client's node address is derived from the
UDP endpoint the relay sees, so if each user runs a local relay that DOSBox
reaches at `127.0.0.1`, two clients can be assigned the same node and collide.
Point each DOSBox directly at the shared hub instead. See
[ROUTING.md](ROUTING.md) for a design sketch that would remove this restriction
(not implemented).

See [BRIDGING.md](BRIDGING.md) for the full design.

## Security

For trunks crossing an untrusted network, give every peer the same secret with
`--secret-file FILE` (at least 16 bytes of random key material, e.g.
`head -c 32 /dev/urandom > trunk.key`). Trunk frames are then authenticated with
a SipHash-2-4 MAC and protected against replay, so a spoofed source address
cannot inject traffic and no VPN is required. The payload is not encrypted; add
a VPN as well if confidentiality matters.

Without `--secret-file`, a trunk is authenticated only by its source address,
which is forgeable on the public internet, so run such trunks over a trusted
network or a VPN. Clients are never authenticated either way, which keeps DOSBox
compatible. See [SECURITY.md](SECURITY.md) for the design and residuals.

Because the relay classifies each participant as a client or a trunk by its
source address, a single source endpoint cannot be both. Run a peer relay and a
DOSBox client on separate hosts.

## Testing

```
make check
```

Runs the `ipxinject`-driven test suites under `tests/`: single-relay
regression, two-relay bridging, forwarding/loop-safety, and authenticated
trunks. See [TESTING.md](TESTING.md).

The same suites can exercise the Windows build under Wine. The relay launcher
is overridable; the injector stays native and reaches the Wine relay over
loopback:

```
make win64
wineserver -p            # keep wineserver warm so launches are reliable
WINEDEBUG=-all IPXRELAY_LAUNCH=wine IPXRELAY_BIN=$PWD/ipxrelay.exe \
    RELAY_SETTLE=3 make check
```

All four suites pass under Wine. See [TESTING.md](TESTING.md) for details.

## Files

| Path | What |
|------|------|
| `ipxrelay.c` | the server |
| `ipx.h` | shared IPX-over-UDP on-wire types |
| `siphash.h` | SipHash-2-4 MAC for authenticated trunks |
| `trunk.h` | trunk envelope wrap/unwrap |
| `tests/` | shell test harness, suites, and `ipxinject` (test-only packet injector) |
| `ipxrelay.8` | manual page |
| `BRIDGING.md` | bridging design |
| `TESTING.md` | test plan |
| `SECURITY.md` | trunk authentication design |
| `ROUTING.md` | design note on layered relays and dynamic addressing (not implemented) |

## License and credits

The original IPX-over-UDP relay is Copyright 2010-2011 H. Peter Anvin, under
the MIT license. The bridging support, test tooling, and documentation are by
Jon Mayo and released into the public domain (CC0-1.0).
