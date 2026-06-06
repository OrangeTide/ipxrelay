# IPX relay bridging

How `ipxrelay` joins two or more relay instances into a single flat IPX segment.
Bridging is implemented; this describes how it works and why it is built this
way. Trunk authentication is covered in [SECURITY.md](SECURITY.md); the tests
are in [TESTING.md](TESTING.md).

## The single-segment hub

Without `--peer`, a relay is one virtual IPX segment carried over UDP. A DOSBox
client sends a registration frame (IPX destination = null address), the relay
pins it to network 0, and `ipx_relay_server` store-and-forwards broadcast and
unicast frames among the registered clients.

A client's node address is synthesized from its UDP source as the relay sees it
(`register_client`): network 0, the 4-byte IP, and the 2-byte UDP port. That
node is meaningful only to the relay that minted it. Clients live in a circular
list and are aged out after `--timeout` seconds of silence.

The hub is deliberately flat. The receive loop rejects any frame with a nonzero
network number, validates checksum and length, and resolves a unicast
destination only among locally registered clients (`find_client`,
`find_local_dst`).

## Bridge, not route

There are two ways to join segments:

- Routing. Give each relay a distinct IPX network number and run IPX RIP and
  SAP, incrementing transport control and honoring the 16-hop limit. This is the
  textbook IPX approach, but DOSBox games discover peers by broadcasting on the
  local net and do not speak RIP, so they never find peers across a routed
  boundary.
- Bridging. Keep every node on network 0 and forward frames between relay
  instances over a configured trunk. The joined segments become one flat
  broadcast domain, which is what the games assume.

`ipxrelay` bridges. The implementation is a learning Ethernet-style bridge
adapted to the UDP transport.

## Clients and trunks

A registered client and a peer relay differ enough to be separate types rather
than one interface abstraction. A client is learned dynamically and expires; a
trunk is configured statically and never does.

```c
struct ipx_client {
    struct ipx_client *next, *prev;
    time_t last_seen;
    struct ipx_addr ipx;		/* synthesized node address */
    struct sockaddr_in sin;		/* UDP endpoint */
};

struct ipx_trunk {
    struct ipx_trunk *next;
    struct sockaddr_in sin;		/* configured peer endpoint */
    uint64_t peer_epoch;		/* replay state, auth mode only */
    uint64_t rwin_top, rwin_mask;
};
```

A trunk is built at startup from `--peer host[:port]`, matched against incoming
frames by UDP source address and port (`find_trunk`), and never freed by the
timeout sweep. A frame arriving from a trunk carries remote nodes and is
injected into the local segment rather than treated as a registration. The
replay fields are used only when a shared secret is configured; see
[SECURITY.md](SECURITY.md).

## Forwarding database

Within one segment the relay resolves a unicast destination by walking the
client list (`find_local_dst`). A node behind a trunk has no local client entry,
so that walk cannot find it. A forwarding database maps a remote node to the
trunk it was last heard on, like a bridge's MAC table:

```c
struct fdb_entry {
    struct fdb_entry *next;		/* hash chain */
    struct ipx_addr node;		/* remote source node */
    struct ipx_trunk *via;		/* trunk to reach it */
    time_t last_seen;
};

#define FDB_HASH 256
```

Every frame seen on a trunk teaches the FDB its source node (`fdb_learn`), so a
later unicast to that node goes out the one trunk (`fdb_lookup`) instead of
flooding. Entries unheard for `--timeout` seconds are aged out (`fdb_age`).
Unknown unicast floods to every trunk, the standard learning-bridge fallback.

## The forwarding loop

`ipx_relay_server` identifies the interface a frame arrived on, then fans it out
to the others:

1. Classify the source. `find_trunk` on the UDP source decides trunk or client.
   With a secret configured, a frame from a trunk source must carry a valid,
   non-replayed envelope or it is dropped before anything else
   ([SECURITY.md](SECURITY.md)).
2. Validate. Reject a short frame, a checksum other than `0xffff`, a length
   outside `30..datagram`, and any nonzero network number.
3. Ingress bookkeeping. A trunk frame teaches the FDB its source node. A client
   frame to the null address is a registration; otherwise it must match a known
   `(source, node)` client or it is dropped, and its idle timer is bumped.
4. Fan out by destination:
   - Broadcast: drop if the dedup cache has seen it; deliver to every local
     client except the sender with transport control zeroed; if the received hop
     count is below the limit, re-send out every trunk except the ingress one
     with the hop count incremented.
   - Unicast to a local node: deliver with transport control zeroed.
   - Unicast to a remote node: send out the learned trunk, or flood all trunks
     if the node is unknown, in either case skipping the ingress trunk and
     incrementing the hop count.

Split horizon is the "skip the ingress interface" rule applied in every fan-out:
a frame is never sent back out the interface it arrived on. A broadcast that
arrives on a trunk is still re-flooded to the relay's other trunks, which is
what carries a broadcast through a multi-hop tree (A-B-C). A tree has no cycles,
so nothing returns to a relay it already left.

## Hop count and loops

The original hub dropped any frame with a nonzero transport-control field,
refusing already-routed frames. Bridging keeps the network-number guard but
repurposes transport control as an inter-relay hop count. `send_trunk` is
reached only while the received count is below `IPX_HOP_LIMIT` (16), and each
trunk hop increments the field, so a frame circulating a loop dies after 16
hops. On delivery to a local client the field is zeroed, so clients always see
pristine frames with `tc=0`. The count is purely an inter-relay loop bound.

The hop count bounds a looped frame's lifetime but does not stop a broadcast
being amplified around a cycle, where every lap spawns a copy to each trunk. The
broadcast dedup cache closes that gap. It signs each broadcast with FNV-1a over
the frame, treating the transport-control byte as zero so the same broadcast at
different hop counts shares one signature, keeps a ring of recent signatures,
and drops any broadcast seen within the window.

Dedup is enabled with `--dedup SECONDS` and off by default: trees and
point-to-point links have no loops, and content hashing would otherwise risk
dropping a legitimately repeated broadcast. A hit drops the frame entirely, no
local delivery and no forward, so each relay forwards a given broadcast at most
once. Unicast is never deduped; unknown unicast that floods relies on the hop
count.

## Topology and loop handling

| Topology                        | What handles loops                        |
|---------------------------------|-------------------------------------------|
| Two relays, one link            | Split horizon. No loop to bound.          |
| Tree of N relays, no redundancy | Split horizon; the hop count is the net.  |
| Mesh with redundant links       | Add `--dedup`; no spanning tree needed.   |

Spanning Tree Protocol (802.1D) and IPX RIP are both deliberately excluded. STP
would buy automatic redundant-link disabling and reconvergence, which is not a
requirement here; the hop count plus dedup cache covers the loop concerns at a
fraction of the complexity.

## Configuration

- `--peer host[:port]` (`-r`), repeatable: add a trunk to a peer relay. Each
  peer resolves through the address parser and appends a `struct ipx_trunk`.
  Without a secret, `find_trunk` authenticates a trunk by UDP source alone,
  adequate only on a LAN or VPN.
- `--dedup SECONDS` (`-D`): broadcast dedup window for meshed topologies; 0
  (default) disables it.
- `--address ADDR` (`-a`): bind a fixed local address so forwarded frames carry
  a predictable source the peer will match.
- `--secret-file FILE` (`-k`): authenticate trunks ([SECURITY.md](SECURITY.md)).
