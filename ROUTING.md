# Dynamic Address Disambiguation for Layered Relays

A design note on making layered (relay-behind-relay) topologies work, and why
it needs a trunk control protocol the current wire format lacks. Nothing here is
implemented; this is a sketch.

## The problem

A relay synthesizes a client's IPX node address from the UDP endpoint it sees:
the 6-byte node is `IPv4(4) | UDP-port(2)` (see `struct ipx_addr` in `ipx.h`),
and the network number is always zero. Node identity therefore comes entirely
from the source address the registering relay observes.

That breaks when relays are layered. If each user runs a local relay and points
DOSBox at `127.0.0.1`, every local relay mints its client's node from the
loopback endpoint `127.0.0.1:<ephemeral-port>`. Two users' DOSBox instances can
independently land on the same port and end up with identical IPX node
addresses. On the shared segment at the hub they collide, and IPX breaks.

Connecting each DOSBox directly to the hub avoids this entirely (nodes are
minted from distinct public/NAT source addresses), and is the recommended setup
for plain players. This note is about the case where layering is genuinely
wanted, for example a site relay aggregating several LAN machines onto one
trunk.

## Why the current protocol cannot do it

The wire format has two message kinds: registration (destination = null node)
and data. There is no control plane, no notion of identity beyond the synthesized
node, and the relay deliberately forces `network == 0` and drops anything else.
There is no field, message, or state in which to negotiate a per-segment
identifier. Any dynamic disambiguation is therefore a real extension: it needs a
control protocol to hand out unique identifiers and per-link state to track them.

Two shapes of solution follow. Approach B is recommended; approach A is recorded
as the heavier alternative.

## Approach B: node translation with an allocated site id (recommended)

Keep the whole system on network zero (so DOSBox stays happy) and make node
addresses globally unique by translating them at the leaf, using a small
per-leaf prefix the hub allocates.

- At join, the hub allocates the leaf a 2-byte site id that is unique among
  its trunks.
- The leaf rewrites addresses crossing the trunk, keeping a translation table:

  ```
  external_node (6 bytes) = site-id(2) | handle(4)
  ```

  `handle` is a per-client value the leaf assigns (a counter or a hash of the
  local node). Because the site id is unique, every external node is globally
  unique.
- On egress (client to trunk) the leaf maps the source node local -> external,
  allocating a mapping for a new client.
- On ingress (trunk to client) the leaf maps the destination node external ->
  local and delivers; a remote peer's external node is passed to the client
  unchanged (the node is opaque to the game).

The hub does not change beyond running the control protocol: it keeps bridging
by node exactly as today, because all external nodes are now unique. No routing
tables, no network numbers, no dependence on game behaviour. This is NAT with a
centrally allocated prefix, not IPX routing.

Cost: a join handshake to allocate the site id, and a translation table at each
leaf. The node stays opaque to the game, which is all DOS IPX games assume.

## Approach A: per-trunk network numbers (IPX routing)

The textbook IPX answer: give each leaf segment a unique 32-bit network number
and route between them.

- At join, the hub allocates a unique network number; the leaf stamps it as the
  source network on egress.
- Relays stop forcing network zero and route by network number, maintaining a
  `network -> trunk` table; transport control becomes a real hop count.
- This is IPX RIP territory.

The catch: network numbers only disambiguate in the core. At the edge, DOSBox
assumes a flat network zero. To benefit, the game itself must honour the network
field in a discovered peer's address and address replies to `(network, node)`.
Some IPX games do; many LAN games treat the segment as flat. That behaviour is
outside our control, so this approach bets on the guest stack and risks breaking
games that ignore the network field. It's also the larger implementation. Not
recommended for a DOSBox bridge; recorded as the textbook-IPX alternative.

## Control protocol sketch

Both approaches need the same thing: a way for a leaf to join, be allocated an
identifier, and keep its trunk alive. The authenticated trunk envelope (see
`SECURITY.md`, `trunk.h`) is the natural carrier; extend it with a type so data
and control share one authenticated, replay-protected channel.

### Envelope v2

```
offset size field
0      4    magic    = "IPXT"
4      1    version  = 2
5      1    type
6      8    epoch          (sender boot nonce)
14     8    seq            (monotonic, all types share one sequence)
22     8    tag            (SipHash-2-4 over the datagram, tag field zeroed)
30     ..   body
```

The v1 envelope (28-byte header, data only) becomes type `DATA` under v2; since
authentication isn't yet released, the header can be redefined rather than
versioned around. The MAC and the per-trunk replay window already in the relay
cover control messages unchanged.

### Message types

```
0  DATA       leaf <-> hub   body = IPX frame (as today)
1  JOIN       leaf  -> hub   request admission and an identifier
2  ASSIGN     hub   -> leaf  grant an identifier and a lease
3  RENEW      leaf  -> hub   refresh the lease (and roaming address)
4  RENEWACK   hub   -> leaf  lease refreshed
5  LEAVE      leaf  -> hub   graceful teardown
6  NAK        hub   -> leaf  rejection (with a reason)
```

### Bodies

```
JOIN
  0  1   mode-requested   0 = node-NAT (flat), 1 = network-routing
  1  1   flags
  2  2   features         (reserved, zero)

ASSIGN
  0  1   mode-granted
  1  1   flags
  2  4   lease-seconds
  mode 0:  6  2   site-id
  mode 1:  6  4   network-number

RENEW
  0  ..  echoes the current assignment (site-id or network-number)

RENEWACK
  0  4   lease-seconds

NAK
  0  1   reason   (1 = bad MAC context, 2 = no identifiers free,
                   3 = unsupported mode, 4 = not joined)
```

### State machine

Leaf:

1. Send `JOIN` (authenticated). Await `ASSIGN`.
2. On `ASSIGN`, adopt the site id (or network number) and begin forwarding
   translated (or stamped) `DATA` frames.
3. Send `RENEW` periodically (for example every lease/3). On `RENEWACK`, extend
   the lease. If the lease lapses, return to step 1.
4. `LEAVE` on shutdown.

Hub:

1. On `JOIN` with a valid MAC: allocate an unused identifier, record the trunk
   `{ source address, identifier, lease expiry, replay window }`, reply
   `ASSIGN`. Reply `NAK` if none free or the mode is unsupported.
2. On `RENEW`: validate the echoed identifier, refresh the lease, and update the
   stored source address from the datagram (endpoint roaming; safe because the
   frame is authenticated). Reply `RENEWACK`.
3. Expire the trunk and free its identifier when the lease lapses.

### What this also buys

The handshake removes the need to statically configure each leaf as a `--peer`
on the hub, the limitation that makes the layered star fail today (see the note
in `SECURITY.md` on endpoint roaming). The hub admits a trunk on a valid `JOIN`
and learns its address from authenticated `JOIN`/`RENEW` traffic, so leaves
behind NAT or with dynamic addresses work.

## Allocation and failure handling

- Identifiers are leased, not permanent, so a vanished leaf frees its id after
  the lease lapses.
- Hub restart loses all leases; leaves re-`JOIN` and may receive different
  identifiers. In-flight game sessions break briefly. Acceptable for the use
  case.
- The identifier spaces exclude reserved values (network 0 and the broadcast
  network for mode 1; site id 0 for mode 0).

## Security

Control messages are authenticated by the same shared-secret MAC as data, so a
spoofer cannot `JOIN` or steal an identifier. With a single shared mesh secret
the MAC proves "some authorized peer", not which one, so any key holder can join
and consume an identifier. Per-peer keys (with a sender id) would add
identification, quotas, and revocation if that ever matters.

## Scope and status

- Star topology with one allocator (the hub). A mesh with multiple allocators
  needs distributed allocation or a designated allocator, which is out of scope.
- No confidentiality (inherited from the trunk envelope); add a VPN if needed.
- Approach B is the recommended path if layering is implemented; approach A is
  recorded as the heavier, game-dependent alternative.
- For plain players, none of this applies: connecting each DOSBox directly to
  the hub avoids the problem and remains the recommendation.
