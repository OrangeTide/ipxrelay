#!/bin/sh
# tests/test-d.sh : suite D, authenticated trunks (--secret-file).
#
# One relay R with a shared secret and one peer P1, played by the injector in
# authenticated trunk role.  A local client cL stays a plain, unauthenticated
# DOSBox-style node, proving auth applies only to trunks.

. "$(dirname -- "$0")/lib.sh"

echo "== Suite D: authenticated trunks =="

RP=12460
P1=12461
CL=24011
SECRET="$TMP/secret"
head -c 32 /dev/urandom > "$SECRET"

# atrunk : injector as an authenticated trunk peer on P1.
atrunk() {
    "$IPXINJECT" -s "$HOST:$RP" -b "$P1" -k "$SECRET" "$@"
}

# ----------------------------------------------------------------------------
# D1: a frame with a valid MAC from the peer is accepted and delivered to the
# local client (which itself uses no authentication).
# ----------------------------------------------------------------------------
relay $RP -k "$SECRET" -r "$HOST:$P1"
( inject $CL -t 3 <<'EOF' >"$TMP/d1cl" 2>&1
register
expect src=10.0.0.1:1 dst=127.0.0.1:24011
EOF
) &
cl=$!
sleep 0.4
atrunk -t 2 <<'EOF' >"$TMP/d1p1" 2>&1
src 10.0.0.1:1
send 127.0.0.1:24011 hello
EOF
if wait $cl; then
    ok "D1 valid-MAC trunk frame accepted; client stays unauthenticated"
else
    bad "D1 valid MAC"; cat "$TMP/d1cl" "$TMP/d1p1"
fi
stop_relays

# ----------------------------------------------------------------------------
# D2: a frame with a corrupted MAC from the peer source is dropped.
# ----------------------------------------------------------------------------
relay $RP -k "$SECRET" -r "$HOST:$P1"
( inject $CL -t 2 <<'EOF' >"$TMP/d2cl" 2>&1
register
expect-timeout
EOF
) &
cl=$!
sleep 0.4
atrunk -t 1 <<'EOF' >"$TMP/d2p1" 2>&1
src 10.0.0.1:1
badmac
send 127.0.0.1:24011 nope
EOF
if wait $cl; then
    ok "D2 bad-MAC trunk frame dropped"
else
    bad "D2 bad MAC"; cat "$TMP/d2cl" "$TMP/d2p1"
fi
stop_relays

# ----------------------------------------------------------------------------
# D3: a raw, unwrapped frame from the peer source is dropped in auth mode (a
# spoofer who knows the peer address but not the key cannot inject).
# ----------------------------------------------------------------------------
relay $RP -k "$SECRET" -r "$HOST:$P1"
( inject $CL -t 2 <<'EOF' >"$TMP/d3cl" 2>&1
register
expect-timeout
EOF
) &
cl=$!
sleep 0.4
# No -k: sends a bare IPX frame from the peer's address.
"$IPXINJECT" -s "$HOST:$RP" -b "$P1" -t 1 <<'EOF' >"$TMP/d3p1" 2>&1
src 10.0.0.1:1
send 127.0.0.1:24011 raw
EOF
if wait $cl; then
    ok "D3 unauthenticated frame from peer address dropped"
else
    bad "D3 raw from peer"; cat "$TMP/d3cl" "$TMP/d3p1"
fi
stop_relays

# ----------------------------------------------------------------------------
# D4: a replayed (byte-identical) trunk frame is dropped; the client receives
# the original exactly once.
# ----------------------------------------------------------------------------
relay $RP -k "$SECRET" -r "$HOST:$P1"
( inject $CL -t 3 <<'EOF' >"$TMP/d4cl" 2>&1
register
expect src=10.0.0.1:1
expect-timeout
EOF
) &
cl=$!
sleep 0.4
atrunk -t 2 <<'EOF' >"$TMP/d4p1" 2>&1
src 10.0.0.1:1
send 127.0.0.1:24011 once
resend
EOF
if wait $cl; then
    ok "D4 replayed trunk frame dropped; delivered exactly once"
else
    bad "D4 replay"; cat "$TMP/d4cl" "$TMP/d4p1"
fi
stop_relays

summary
