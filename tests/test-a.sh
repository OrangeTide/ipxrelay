#!/bin/sh
# tests/test-a.sh : suite A, single-relay regression.
#
# Proves the relay's single-segment behavior is intact.  These cases must pass
# against the unmodified relay and continue to pass after the bridging changes.

. "$(dirname -- "$0")/lib.sh"

echo "== Suite A: single-relay regression =="

# ----------------------------------------------------------------------------
# A1: register one client; the ack must name the bound node (IP:port).
# ----------------------------------------------------------------------------
start_relay 12340
if printf 'register\n' | inject 23001 -t 2 \
        | grep -q 'REGISTERED node=127.0.0.1:23001'; then
    ok "A1 registration ack names the bound node"
else
    bad "A1 registration ack"
fi
stop_relay

# ----------------------------------------------------------------------------
# A2: unicast c1->c2 reaches c2 only, frame intact.
# ----------------------------------------------------------------------------
start_relay 12341
( printf 'register\nexpect src=127.0.0.1:23011 dst=127.0.0.1:23012\n' \
    | inject 23012 -t 3 >"$TMP/a2rx" 2>&1 ) &
rx=$!
sleep 0.4
printf 'register\nsend 127.0.0.1:23012 hello-ipx\n' \
    | inject 23011 -t 2 >"$TMP/a2tx" 2>&1
if wait $rx; then
    ok "A2 unicast delivered to destination only"
else
    bad "A2 unicast"; cat "$TMP/a2rx"
fi
stop_relay

# ----------------------------------------------------------------------------
# A3: broadcast reaches every other client but not the sender (split horizon).
# ----------------------------------------------------------------------------
start_relay 12342
( printf 'register\nexpect dst=bcast\n' | inject 23022 -t 3 >"$TMP/a3b" 2>&1 ) &
b=$!
( printf 'register\nexpect dst=bcast\n' | inject 23023 -t 3 >"$TMP/a3c" 2>&1 ) &
c=$!
sleep 0.5
printf 'register\nbcast greetings\nexpect-timeout\n' \
    | inject 23021 -t 2 >"$TMP/a3a" 2>&1
a=$?
if wait $b && wait $c && [ $a -eq 0 ]; then
    ok "A3 broadcast to others, not echoed to sender"
else
    bad "A3 broadcast"; cat "$TMP/a3a" "$TMP/a3b" "$TMP/a3c"
fi
stop_relay

# ----------------------------------------------------------------------------
# A4: a data frame from a source that never registered is dropped.
# ----------------------------------------------------------------------------
start_relay 12343
( printf 'register\nexpect-timeout\n' | inject 23032 -t 3 >"$TMP/a4rx" 2>&1 ) &
rx=$!
sleep 0.4
printf 'src 127.0.0.1:23031\nsend 127.0.0.1:23032 sneaky\n' \
    | inject 23031 -t 2 >"$TMP/a4tx" 2>&1
if wait $rx; then
    ok "A4 unregistered source dropped"
else
    bad "A4 unregistered source"; cat "$TMP/a4rx"
fi
stop_relay

# ----------------------------------------------------------------------------
# A5: malformed frames must be dropped at the validation guards.  The sender is
# a registered client, so a well-formed broadcast would reach the receiver
# (see A3); a timeout proves the malformed override caused the drop.
# ----------------------------------------------------------------------------
start_relay 12345

# a5_drop LABEL RXPORT TXPORT OVERRIDE-COMMANDS
a5_drop() {
    label=$1; rxp=$2; txp=$3; ov=$4
    ( printf 'register\nexpect-timeout\n' | inject $rxp -t 1 >"$TMP/a5_$label.rx" 2>&1 ) &
    rx=$!
    sleep 0.3
    printf "register\n${ov}bcast malformed\n" | inject $txp -t 1 >"$TMP/a5_$label.tx" 2>&1
    if wait $rx; then
        ok "A5 $label dropped"
    else
        bad "A5 $label not dropped"; cat "$TMP/a5_$label.rx"
    fi
}

a5_drop bad-checksum    23051 23052 'cksum 0\n'
a5_drop length-too-low  23053 23054 'hlen 20\n'
a5_drop length-too-high 23055 23056 'hlen 100\n'
a5_drop nonzero-network 23057 23058 'dstnet 1\n'

stop_relay

# ----------------------------------------------------------------------------
# A6: a client idle past the timeout is reaped; a later unicast to it is
# undeliverable.  Relay timeout set to 1s.
# ----------------------------------------------------------------------------
start_relay 12344 -t 1
( printf 'register\nexpect-timeout\n' | inject 23041 -t 4 >"$TMP/a6rx" 2>&1 ) &
rx=$!
sleep 2     # exceed the relay timeout so the idle client goes stale
printf 'register\nsend 127.0.0.1:23041 late\n' \
    | inject 23042 -t 2 >"$TMP/a6tx" 2>&1
if wait $rx; then
    ok "A6 stale client reaped, unicast undelivered"
else
    bad "A6 timeout reap"; cat "$TMP/a6rx"
fi
stop_relay

summary
