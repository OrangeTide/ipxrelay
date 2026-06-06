# tests/lib.sh : shared helpers for the ipxrelay test harness (POSIX sh)
# PUBLIC DOMAIN (CC0-1.0)
#
# Sourced by the per-suite scripts (test-a.sh, ...).  Provides relay
# lifecycle management, pass/fail accounting, and a temp workspace.

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
HOST=127.0.0.1

# The relay launcher is overridable so the suites can target a Windows build
# under Wine instead of the native binary.  The injector stays native and
# reaches the relay over loopback either way.  To run against Wine:
#
#   make win64
#   wineserver -p            # keep wineserver warm so launches are reliable
#   WINEDEBUG=-all IPXRELAY_LAUNCH=wine IPXRELAY_BIN=$PWD/ipxrelay.exe \
#       RELAY_SETTLE=3 make check
#
# IPXRELAY_LAUNCH is a command prefix (e.g. "wine"), empty for native.
# RELAY_SETTLE is how long to wait after launching a relay before using it;
# Wine needs a few seconds, and a persistent wineserver avoids cold-start
# flakiness on the first relay.
IPXRELAY_LAUNCH="${IPXRELAY_LAUNCH:-}"
IPXRELAY_BIN="${IPXRELAY_BIN:-$ROOT/ipxrelay}"
RELAY_SETTLE="${RELAY_SETTLE:-0.3}"
IPXINJECT="$ROOT/tests/ipxinject"

TMP=$(mktemp -d)
PASS=0
FAIL=0
RELAY_PIDS=
RELAY_PORT=

cleanup() {
    stop_relays
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

# relay PORT [extra relay args...] -- start one relay, tracked for cleanup.
relay() {
    port=$1
    shift
    # $IPXRELAY_LAUNCH is intentionally unquoted: empty for native, "wine" etc.
    $IPXRELAY_LAUNCH "$IPXRELAY_BIN" -F -a "$HOST" -p "$port" "$@" &
    RELAY_PIDS="$RELAY_PIDS $!"
    RELAY_PORT=$port      # last started, used by the single-relay inject()
    sleep "$RELAY_SETTLE"
}

# start_relay PORT [args...] -- single-relay convenience (suite A).
start_relay() {
    relay "$@"
}

stop_relays() {
    # Killing the tracked PID is enough even under Wine: the launcher process
    # and the relay it started terminate together.
    for p in $RELAY_PIDS; do
        kill "$p" 2>/dev/null
        wait "$p" 2>/dev/null
    done
    RELAY_PIDS=
    return 0
}

# Back-compat alias for suites that start/stop one relay at a time.
stop_relay() {
    stop_relays
}

# inject BINDPORT [extra injector args...] -- talk to the last-started relay.
inject() {
    bindport=$1
    shift
    "$IPXINJECT" -s "$HOST:$RELAY_PORT" -b "$bindport" "$@"
}

ok()  { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; }
skip() { printf 'SKIP  %s\n' "$1"; }

summary() {
    printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
    [ "$FAIL" -eq 0 ]
}
