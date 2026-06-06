#!/bin/sh
# tests/test-c.sh : suite C, forwarding precision and loop safety.
#
# One real relay R with two configured peers P1 and P2.  The injector plays
# both peers in trunk role, forging frames with arbitrary source nodes and
# transcontrol so split horizon, FDB precision and the hop-count TTL can be
# checked deterministically.  R also has one local client cL.

. "$(dirname -- "$0")/lib.sh"

echo "== Suite C: forwarding precision and loop safety =="

RP=12360        # relay listen port
P1=12361        # peer 1 (injected sender, trunk role)
P2=12362        # peer 2 (observer, trunk role)
P3=12363        # peer 3 (observer, trunk role)
CL=23121        # local client

# trunk PORT [args...] -- run the injector in trunk role bound to a peer port.
trunk() {
    port=$1
    shift
    "$IPXINJECT" -s "$HOST:$RP" -b "$port" "$@"
}

# ----------------------------------------------------------------------------
# C-SH: split horizon.  A broadcast injected on trunk P1 reaches the local
# client and the other trunk P2, but is never echoed back to P1.
# ----------------------------------------------------------------------------
relay $RP -r "$HOST:$P1" -r "$HOST:$P2"
( trunk $P2 -t 3 <<'EOF' >"$TMP/csh_p2" 2>&1
expect dst=bcast
EOF
) &
p2=$!
( inject $CL -t 3 <<'EOF' >"$TMP/csh_cl" 2>&1
register
expect dst=bcast
EOF
) &
cl=$!
sleep 0.5
trunk $P1 -t 2 <<'EOF' >"$TMP/csh_p1" 2>&1
src 10.0.0.5:1000
tc 0
bcast horizon
expect-timeout
EOF
p1=$?
if wait $p2 && wait $cl && [ $p1 -eq 0 ]; then
    ok "C-SH broadcast to local + other trunk, not echoed to ingress"
else
    bad "C-SH split horizon"; cat "$TMP/csh_p1" "$TMP/csh_p2" "$TMP/csh_cl"
fi
stop_relays

# ----------------------------------------------------------------------------
# C-FDB: FDB precision.  After R learns remote node X via P1 (taught by a
# unicast to the local client), a reply to X is sent to P1 only, not P2.
# ----------------------------------------------------------------------------
relay $RP -r "$HOST:$P1" -r "$HOST:$P2"
( trunk $P2 -t 4 <<'EOF' >"$TMP/cfdb_p2" 2>&1
expect-timeout
EOF
) &
p2=$!
( inject $CL -t 4 <<EOF >"$TMP/cfdb_cl" 2>&1
register
expect src=10.0.0.6:2000
send 10.0.0.6:2000 reply
EOF
) &
cl=$!
sleep 0.5
trunk $P1 -t 4 <<EOF >"$TMP/cfdb_p1" 2>&1
src 10.0.0.6:2000
send 127.0.0.1:$CL teach
expect dst=10.0.0.6:2000
EOF
p1=$?
if wait $p2 && wait $cl && [ $p1 -eq 0 ]; then
    ok "C-FDB learned unicast goes to one trunk only"
else
    bad "C-FDB precision"; cat "$TMP/cfdb_p1" "$TMP/cfdb_p2" "$TMP/cfdb_cl"
fi
stop_relays

# ----------------------------------------------------------------------------
# C1: TTL decrement.  A broadcast injected with tc=0 is forwarded to P2 with
# tc=1, while the local client sees tc=0.
# ----------------------------------------------------------------------------
relay $RP -r "$HOST:$P1" -r "$HOST:$P2"
( trunk $P2 -t 3 <<'EOF' >"$TMP/c1_p2" 2>&1
expect dst=bcast tc=1
EOF
) &
p2=$!
( inject $CL -t 3 <<'EOF' >"$TMP/c1_cl" 2>&1
register
expect dst=bcast tc=0
EOF
) &
cl=$!
sleep 0.5
trunk $P1 -t 2 <<'EOF' >"$TMP/c1_p1" 2>&1
src 10.0.0.7:3
tc 0
bcast hop
EOF
if wait $p2 && wait $cl; then
    ok "C1 transcontrol incremented across trunk, zeroed to local"
else
    bad "C1 TTL decrement"; cat "$TMP/c1_p1" "$TMP/c1_p2" "$TMP/c1_cl"
fi
stop_relays

# ----------------------------------------------------------------------------
# C2: TTL drop.  A broadcast injected with tc=16 is not forwarded to P2, but
# the local client still receives it (the TTL gates only inter-relay hops).
# ----------------------------------------------------------------------------
relay $RP -r "$HOST:$P1" -r "$HOST:$P2"
( trunk $P2 -t 3 <<'EOF' >"$TMP/c2_p2" 2>&1
expect-timeout
EOF
) &
p2=$!
( inject $CL -t 3 <<'EOF' >"$TMP/c2_cl" 2>&1
register
expect dst=bcast tc=0
EOF
) &
cl=$!
sleep 0.5
trunk $P1 -t 2 <<'EOF' >"$TMP/c2_p1" 2>&1
src 10.0.0.8:4
tc 16
bcast dead
EOF
if wait $p2 && wait $cl; then
    ok "C2 hop-limit frame dropped at trunk, still delivered locally"
else
    bad "C2 TTL drop"; cat "$TMP/c2_p1" "$TMP/c2_p2" "$TMP/c2_cl"
fi
stop_relays

# ----------------------------------------------------------------------------
# C-AGE: a learned FDB entry is aged out after the timeout.  R learns node X
# via P1 (a self-addressed frame, which R does not forward), then sits idle
# past the 1s timeout.  A later unicast to X must no longer be directed to P1
# only; with the entry gone it floods to the other trunks, so observer P3
# receives it.  Two probes are sent because aging runs at the top of the loop
# using the previous packet's timestamp, so the first probe triggers the sweep
# and the second is the one that floods.
# ----------------------------------------------------------------------------
relay $RP -t 1 -r "$HOST:$P1" -r "$HOST:$P2" -r "$HOST:$P3"
( trunk $P3 -t 5 <<'EOF' >"$TMP/cage_p3" 2>&1
expect dst=10.0.0.9:9
EOF
) &
p3=$!
# P1 teaches X via a self-addressed frame (src == dst == X, not forwarded).
trunk $P1 -t 1 <<'EOF' >"$TMP/cage_p1" 2>&1
src 10.0.0.9:9
send 10.0.0.9:9 teach
EOF
sleep 3     # exceed the 1s timeout so the learned entry goes stale
# P2 probes X twice; the second floods once the stale entry has been swept.
trunk $P2 -t 1 <<'EOF' >"$TMP/cage_p2" 2>&1
src 10.0.0.2:2
send 10.0.0.9:9 probe
send 10.0.0.9:9 probe
EOF
if wait $p3; then
    ok "C-AGE stale FDB entry aged out, unicast re-floods"
else
    bad "C-AGE entry not aged"; cat "$TMP/cage_p1" "$TMP/cage_p2" "$TMP/cage_p3"
fi
stop_relays

# ----------------------------------------------------------------------------
# C3: triangle loop.  Three relays A-B-C in a cycle, dedup enabled, one
# broadcast from a client on A.  Each of the clients on B and C must receive
# exactly one copy (expect the broadcast, then expect-timeout: no duplicate).
# Without dedup the broadcast amplifies around the cycle and the second
# expect-timeout would fail.
# ----------------------------------------------------------------------------
TA=12370
TB=12371
TC=12372
relay $TA -r "$HOST:$TB" -r "$HOST:$TC" -D 5
relay $TB -r "$HOST:$TA" -r "$HOST:$TC" -D 5
relay $TC -r "$HOST:$TA" -r "$HOST:$TB" -D 5

( printf 'register\nexpect dst=bcast\nexpect-timeout\n' \
    | "$IPXINJECT" -s "$HOST:$TB" -b 23131 -t 3 >"$TMP/c3b" 2>&1 ) &
cb=$!
( printf 'register\nexpect dst=bcast\nexpect-timeout\n' \
    | "$IPXINJECT" -s "$HOST:$TC" -b 23132 -t 3 >"$TMP/c3c" 2>&1 ) &
cc=$!
sleep 0.5
printf 'register\nbcast loop-me\n' \
    | "$IPXINJECT" -s "$HOST:$TA" -b 23130 -t 2 >"$TMP/c3a" 2>&1
if wait $cb && wait $cc; then
    ok "C3 triangle: each client gets exactly one copy (dedup)"
else
    bad "C3 triangle loop suppression"; cat "$TMP/c3a" "$TMP/c3b" "$TMP/c3c"
fi
stop_relays

summary
