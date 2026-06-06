# Trunk authentication

By default a trunk between peer relays relies on a VPN underneath (WireGuard,
for example) for authenticity, integrity, and confidentiality. With
`--secret-file`, `ipxrelay` authenticates trunk frames at the application layer
instead, so `--peer` bridging can run directly over the public internet without
a VPN.

## Trust model without authentication

Without a secret, a trunk frame is accepted when its UDP source address and
port match a configured `--peer` (see `find_trunk` in `ipxrelay.c`). Such a
frame bypasses client registration: it may carry any source node, poison the
forwarding database, and inject broadcasts.

UDP source addresses are forgeable, so on the public internet this check is not
a security control:

- An off-path attacker who knows or guesses a peer's address and port can
  blind-spoof trunk frames to inject IPX traffic, poison the FDB to blackhole
  or redirect unicast, or start a broadcast storm.
- An on-path attacker can also read, replay, and modify trunk traffic.

The source-address match is what makes a VPN necessary. The goal of trunk
authentication is to remove that necessity for everything except confidentiality.

## What authentication protects

In order of value to an attacker:

1. Authenticity and integrity of trunk frames: no injection, FDB poisoning, or
   forged broadcasts.
2. Replay resistance: a captured frame cannot be re-sent later.

Confidentiality of the IPX payload is out of scope. It has little value for
retro game traffic, and providing it would amount to re-implementing a VPN
inside the relay.

## The envelope

With `--secret-file FILE`, frames between peer relays are wrapped in an
authenticated envelope:

```
magic(4) | epoch(8) | seq(8) | tag(8) | <IPX frame>
```

- `tag = SipHash-2-4(key, magic || epoch || seq || 0 || IPX frame)`, computed
  with the tag field zeroed (see `trunk.h` and `siphash.h`). The key is the
  first 16 bytes of the secret file.
- A frame from a configured peer is accepted only if its tag verifies under the
  shared key. A forged, modified, or unauthenticated frame from that source is
  dropped before it reaches the trunk path. Clients (non-peer sources) are never
  authenticated, so DOSBox compatibility is unaffected.
- `seq` is a monotonic per-sender counter. `epoch` is a boot nonce chosen at
  start-up. The receiver keeps a 64-entry sliding window of sequence numbers
  per trunk and rejects replays. A peer restart picks a fresh `epoch`, which
  resets the window, so frames captured under an old epoch cannot be replayed
  against the new one.

SipHash-2-4 (Aumasson and Bernstein) is a keyed PRF for authenticating short
messages, around 100 lines of public-domain C with no external dependency. It
suits this threat model and the project's minimalism. HMAC-SHA-256 is the more
conventional choice but needs a SHA-256 implementation (around 300 lines); it's
not used here.

The source-address match is retained alongside the MAC. It no longer provides
authenticity; it identifies the ingress trunk for split horizon.

## Key distribution

A single shared mesh secret is used: the same key on every peer. Generate one,
for example:

```
head -c 32 /dev/urandom > trunk.key
```

and copy the file to every peer over a secure channel. Passing the key through
a file rather than a command-line argument keeps it out of `ps` output.

Per-peer keys, with a sender-id field for identifying and revoking individual
peers, would be more machinery than a small operator-run mesh needs, and are
not implemented.

## Limitations

- No confidentiality. The IPX payload travels in clear text. Run a VPN as well
  if game traffic must be private.
- No endpoint roaming. Peer send-addresses are still the statically configured
  `--peer` values, so a peer needs a stable address. The MAC makes it safe to
  adopt the authenticated source as the send endpoint (for NAT and dynamic
  IPs), but that isn't yet done.
- Epoch uniqueness. The boot nonce is `time() << 16` XORed with the low 16 bits
  of the PID. Two restarts of one peer within the same second with colliding
  PID bits could reuse an epoch; the replay window would then briefly reject the
  restarted peer's low sequence numbers until they advance. This is negligible
  in practice.
- Single shared key. The MAC proves "some authorized peer", not which one.
  Per-peer keys would add identification and revocation.
