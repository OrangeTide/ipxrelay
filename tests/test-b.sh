#!/bin/sh
# tests/test-b.sh : suite B, two real relays bridged point-to-point.
#
# Relay A and relay B each list the other as a --peer.  Both bind loopback so
# their forwarded frames carry a deterministic source the other recognises as
# a trunk.

. "$(dirname -- "$0")/lib.sh"

echo "== Suite B: two-relay bridge =="

PA=12350
PB=12351

# ----------------------------------------------------------------------------
# B1: a broadcast from a client on A reaches a client on B exactly once, and
# is delivered with transcontrol zeroed.
# ----------------------------------------------------------------------------
relay $PA -r "$HOST:$PB"
relay $PB -r "$HOST:$PA"

( printf 'register\nexpect src=127.0.0.1:23101 dst=bcast tc=0\nexpect-timeout\n' \
    | "$IPXINJECT" -s "$HOST:$PB" -b 23102 -t 3 >"$TMP/b1rx" 2>&1 ) &
rx=$!
sleep 0.4
printf 'register\nbcast cross-segment\n' \
    | "$IPXINJECT" -s "$HOST:$PA" -b 23101 -t 2 >"$TMP/b1tx" 2>&1
if wait $rx; then
    ok "B1 broadcast crosses trunk once, tc zeroed"
else
    bad "B1 broadcast across trunk"; cat "$TMP/b1rx"
fi
stop_relays

# ----------------------------------------------------------------------------
# B2: unicast both directions.  cA->cB exercises the cold-FDB flood path;
# the reverse cB->cA exercises the learned-FDB path.  Both must arrive.
# ----------------------------------------------------------------------------
relay $PA -r "$HOST:$PB"
relay $PB -r "$HOST:$PA"

# cB: register, receive the forward unicast, then reply to cA.
( printf 'register\nexpect src=127.0.0.1:23111 dst=127.0.0.1:23112\nsend 127.0.0.1:23111 pong\n' \
    | "$IPXINJECT" -s "$HOST:$PB" -b 23112 -t 4 >"$TMP/b2b" 2>&1 ) &
cb=$!
sleep 0.4
# cA: register, send the forward unicast, then receive the reply.
( printf 'register\nsend 127.0.0.1:23112 ping\nexpect src=127.0.0.1:23112 dst=127.0.0.1:23111\n' \
    | "$IPXINJECT" -s "$HOST:$PA" -b 23111 -t 4 >"$TMP/b2a" 2>&1 ) &
ca=$!
if wait $cb && wait $ca; then
    ok "B2 unicast both directions across trunk (flood + learned FDB)"
else
    bad "B2 bidirectional unicast"; cat "$TMP/b2a" "$TMP/b2b"
fi
stop_relays

summary
