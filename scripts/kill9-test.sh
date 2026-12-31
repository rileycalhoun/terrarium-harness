#!/usr/bin/env bash
# kill9-test.sh — crash-consistency proof for the store (GL-03).
#
# Starts the harness on a scratch database, signs up, hires an
# agent, and sends messages until several are acknowledged (the
# server persists before it answers, so an acknowledged message is
# a durability promise). Then it kill -9s the server mid-traffic —
# no shutdown, no final persist — restarts it on the same database,
# and asserts the promises survived: the server answers, login still
# works, and every acknowledged message is in the history.
#
# Usage: scripts/kill9-test.sh [path-to-harness-binary]
# With no argument it builds the bridge and the harness first
# (cargo + blood must be on PATH; set CARGO/BLOOD to override the
# commands). KILL9_PORT overrides the port (default 18099).
# Prints PASS, or FAIL with the assertion that broke, and removes
# its scratch directory either way.

set -u
cd "$(dirname "$0")/.."

BIN="${1:-}"
PORT="${KILL9_PORT:-18099}"
BASE="http://127.0.0.1:$PORT"
SCRATCH="$(mktemp -d)"
PID=""

cleanup() {
    if [ -n "$PID" ]; then kill -9 "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; fi
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

fail() { echo "FAIL: $1"; exit 1; }

if [ -z "$BIN" ]; then
    CARGO="${CARGO:-cargo +1.99.1}"
    BLOOD="${BLOOD:-blood}"
    (cd bridge && $CARGO build --release) || fail "bridge build"
    $BLOOD build >/dev/null || fail "harness build"
    BIN="$PWD/harness"
fi
[ -x "$BIN" ] || fail "harness binary not found: $BIN"

start_server() {
    TERRARIUM_INVITE="kill9-invite" TERRARIUM_BIND="127.0.0.1" \
    TERRARIUM_DB_PATH="$SCRATCH/harness.db" PORT="$PORT" \
        "$BIN" >"$SCRATCH/server.log" 2>&1 &
    PID=$!
    for _ in $(seq 1 50); do
        code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/agents" 2>/dev/null)"
        [ "$code" = "401" ] && return 0
        kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/server.log"; fail "server exited during startup"; }
        sleep 0.2
    done
    cat "$SCRATCH/server.log"
    fail "server did not answer on $BASE"
}

json_field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }

start_server

# Sign up (invite seeded from TERRARIUM_INVITE) and hire an agent.
resp="$(curl -s -w '\n%{http_code}' -X POST "$BASE/accounts" \
    -d '{"invite_code":"kill9-invite","email":"kill9@test.local","password":"kill9-password"}')"
[ "$(echo "$resp" | tail -1)" = "201" ] || fail "signup: $resp"
TOKEN="$(echo "$resp" | head -1 | json_field device_token)"
[ -n "$TOKEN" ] || fail "signup returned no device_token: $resp"
AUTH="Authorization: Bearer $TOKEN"

resp="$(curl -s -w '\n%{http_code}' -X POST "$BASE/agents" -H "$AUTH" \
    -d '{"name":"echo","role":"kill9 test agent"}')"
[ "$(echo "$resp" | tail -1)" = "201" ] || fail "hire: $resp"
AGENT_ID="$(echo "$resp" | head -1 | json_field id)"
[ -n "$AGENT_ID" ] || fail "hire returned no agent id: $resp"

# Three messages, each acknowledged before the next is sent.
for n in one two three; do
    code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/agents/$AGENT_ID/messages" \
        -H "$AUTH" -d "{\"text\":\"kill9 message $n\",\"client_key\":\"kill9-$n\"}")"
    [ "$code" = "200" ] || fail "send of message $n was not acknowledged (HTTP $code)"
done

# A burst of further traffic in flight, then the kill.
( for i in $(seq 4 60); do
      curl -s -o /dev/null -X POST "$BASE/agents/$AGENT_ID/messages" \
          -H "$AUTH" -d "{\"text\":\"burst $i\",\"client_key\":\"burst-$i\"}" &
  done; wait ) &
BURST=$!
sleep 0.3
kill -9 "$PID" || fail "could not kill -9 the server"
wait "$PID" 2>/dev/null
PID=""
kill -9 "$BURST" 2>/dev/null; wait "$BURST" 2>/dev/null

# Restart on the same database and check the promises.
start_server

code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/agents" -H "$AUTH")"
[ "$code" = "200" ] || fail "the pre-kill device token no longer works after restart (HTTP $code)"

resp="$(curl -s -w '\n%{http_code}' -X POST "$BASE/accounts/login" \
    -d '{"email":"kill9@test.local","password":"kill9-password"}')"
[ "$(echo "$resp" | tail -1)" = "200" ] || fail "login after restart: $resp"
TOKEN2="$(echo "$resp" | head -1 | json_field device_token)"
[ -n "$TOKEN2" ] || fail "login after restart returned no device_token: $resp"

# The history pages at 50 messages; the burst traffic pushed the
# acknowledged three onto a later page, so walk the cursor to the
# end before checking.
history=""
cursor=""
while :; do
    page="$(curl -s "$BASE/agents/$AGENT_ID/messages${cursor:+?cursor=$cursor}" -H "Authorization: Bearer $TOKEN2")"
    history="$history$page"
    cursor="$(echo "$page" | sed -n 's/.*"next_cursor":"\([0-9]*\)".*/\1/p')"
    [ -z "$cursor" ] && break
done
for n in one two three; do
    case "$history" in
        *"kill9 message $n"*) ;;
        *) fail "acknowledged message $n is missing from the history after restart: $history" ;;
    esac
done

echo "PASS: server answered after kill -9 and restart, login works, and all 3 acknowledged messages are in the history"
