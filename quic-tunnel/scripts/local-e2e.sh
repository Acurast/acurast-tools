#!/usr/bin/env bash
# Local end-to-end check of the relay and client binaries, over QUIC and HTTP/2:
#   - the standalone relay (`server`): `<client_id>.<suffix>` tunnels (primary
#     with a seeded cert, self-signed secondary, H2 pool) and the refusal of a
#     named label, since it has no auth handler;
#   - the dev relay (tunnel-server/examples/dev_relay.rs, admits everyone):
#     a named label served, terminated with a reason and reconnected;
#   - the client's own refusal of invalid labels.
# Nothing here reaches the internet: the client's ACME is skipped by seeding a
# self-signed cert, so real issuance, the TXT check and the node's auth handler
# stay untested.
#
# Usage: quic-tunnel/scripts/local-e2e.sh
#   OLD_REF=<git ref>  also runs a client built from that ref against both relays
#   KEEP=1             keeps the work dir (logs, keys) after the run
# Requires: cargo, openssl, curl, python3, nc.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
BIN="$ROOT/target/debug"
WORK=$(mktemp -d)
PIDS=()
PASSED=0
FAILED=0

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    if [ "${KEEP:-}" = 1 ] || [ "$FAILED" -gt 0 ]; then
        echo "logs and keys kept in $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

check() { # check <description> <command...>
    local what=$1
    shift
    if "$@"; then
        echo "PASS  $what"
        PASSED=$((PASSED + 1))
    else
        echo "FAIL  $what"
        FAILED=$((FAILED + 1))
    fi
}

wait_until() { # wait_until <seconds> <command...>
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 0.5
    done
}

free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

new_key() { # new_key <name>: PKCS#8 DER as the client reads it, plus a PEM copy
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/$1.pem" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$WORK/$1.pem" -outform DER -out "$WORK/$1.key"
}

client_id() { # hex(sha256(SEC1-compressed pubkey))[0..8], as the client derives it
    openssl ec -in "$WORK/$1.pem" -pubout -conv_form compressed -outform DER 2>/dev/null |
        tail -c 33 | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n' | cut -c1-16
}

seed_cert() { # seed_cert <key> <host>: what ACME would issue, self-signed
    openssl req -x509 -new -key "$WORK/$1.pem" -subj "/CN=$2" \
        -addext "subjectAltName=DNS:$2" -days 365 -out "$WORK/$1.crt" 2>/dev/null
}

serves() { # serves <host>: the tunnel for <host> reaches the local service
    curl -sk --max-time 3 --resolve "$1:$PUB:127.0.0.1" "https://$1:$PUB/hello.txt" 2>/dev/null |
        grep -qx "$TOKEN"
}
not_serves() { ! serves "$1"; }
logged() { grep -qF "$2" "$WORK/$1.log"; }

start_client() { # start_client <name> <binary> <primary key> <args...>
    local name=$1 bin=$2 key=$3
    shift 3
    (cd "$WORK" && RUST_LOG=info exec "$bin" --server "127.0.0.1:$API" \
        --local "127.0.0.1:$SVC" --domain-suffix localhost --pool-size 2 \
        --primary-key "$key.key" --cert-pem "$key.crt" "$@" >"$WORK/$name.log" 2>&1) &
    CLIENT_PID=$!
    PIDS+=("$CLIENT_PID")
}
stop() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }

start_relay() { # start_relay <name> <command...>, on the ports in $API and $PUB
    local name=$1
    shift
    # A background job reads /dev/null unless redirected itself.
    RUST_LOG=info "$@" <"${RELAY_STDIN:-/dev/null}" >"$WORK/$name.log" 2>&1 &
    RELAY_PID=$!
    PIDS+=("$RELAY_PID")
    wait_until 10 nc -z 127.0.0.1 "$API" 2>/dev/null || { echo "relay $name did not start"; exit 1; }
}

echo "building..."
cargo build -q -p tunnel-relay -p tunnel-cli
cargo build -q -p tunnel-server --example dev_relay
CLIENT="$BIN/client"
OLD_CLIENT=""
if [ -n "${OLD_REF:-}" ]; then
    echo "building the client at $OLD_REF..."
    git -C "$ROOT" worktree add -q --detach "$WORK/old" "$OLD_REF"
    (cd "$WORK/old" && CARGO_TARGET_DIR="$ROOT/target/old-ref" cargo build -q -p tunnel-cli)
    git -C "$ROOT" worktree remove --force "$WORK/old"
    OLD_CLIENT="$ROOT/target/old-ref/debug/client"
fi

TOKEN="tunnel-e2e-$RANDOM$RANDOM"
mkdir -p "$WORK/www"
echo "$TOKEN" >"$WORK/www/hello.txt"
SVC=$(free_port)
python3 -m http.server "$SVC" --bind 127.0.0.1 --directory "$WORK/www" >/dev/null 2>&1 &
PIDS+=("$!")

# A hex client: primary <id>.localhost with a seeded cert, plus a secondary.
hex_client() { # hex_client <name> <binary> <transport flags...>
    local name=$1 bin=$2
    shift 2
    new_key "$name-pri"
    new_key "$name-sec"
    PRI_HOST="$(client_id "$name-pri").localhost"
    SEC_HOST="$(client_id "$name-sec").localhost"
    seed_cert "$name-pri" "$PRI_HOST"
    start_client "$name" "$bin" "$name-pri" --secondary-key "$name-sec.key" "$@"
}

# A named client: primary myapp.localhost with a seeded cert, plus a secondary.
named_client() { # named_client <name> <transport flags...>
    local name=$1
    shift
    new_key "$name-pri"
    new_key "$name-sec"
    SEC_HOST="$(client_id "$name-sec").localhost"
    seed_cert "$name-pri" myapp.localhost
    start_client "$name" "$CLIENT" "$name-pri" --secondary-key "$name-sec.key" --label MyApp "$@"
}

echo "== client: label validation"
for label in 0123456789abcdef my_app -myapp; do
    new_key "invalid"
    check "--label $label is refused at startup" \
        bash -c "! (cd '$WORK' && '$CLIENT' --server 127.0.0.1:1 --primary-key invalid.key \
            --label='$label' >'$WORK/invalid.log' 2>&1) && grep -q 'label' '$WORK/invalid.log'"
done

for transport in quic h2; do
    flags=()
    [ "$transport" = h2 ] && flags=(--force-h2)

    echo "== standalone relay, $transport"
    API=$(free_port)
    PUB=$(free_port)
    start_relay "relay-$transport" "$BIN/server" --bind-addr 127.0.0.1 --api-port "$API" --pub-port "$PUB"

    hex_client "hex-$transport" "$CLIENT" "${flags[@]+"${flags[@]}"}"
    check "hex primary $PRI_HOST is served" wait_until 20 serves "$PRI_HOST"
    check "secondary $SEC_HOST is served" wait_until 20 serves "$SEC_HOST"
    stop "$CLIENT_PID"
    check "a stopped client is no longer served" wait_until 10 not_serves "$PRI_HOST"

    named_client "refused-$transport" "${flags[@]+"${flags[@]}"}"
    check "label refused: named domains need an auth handler" wait_until 20 logged "refused-$transport" \
        "rejected by relay: unauthorized: named domains need an auth handler"
    check "secondary of the refused client is served" wait_until 20 serves "$SEC_HOST"
    stop "$CLIENT_PID"

    if [ -n "$OLD_CLIENT" ]; then
        hex_client "old-$transport" "$OLD_CLIENT" "${flags[@]+"${flags[@]}"}"
        check "client at $OLD_REF: hex primary is served" wait_until 20 serves "$PRI_HOST"
        check "client at $OLD_REF: secondary is served" wait_until 20 serves "$SEC_HOST"
        stop "$CLIENT_PID"
    fi
    stop "$RELAY_PID"

    echo "== dev relay, $transport"
    API=$(free_port)
    PUB=$(free_port)
    # The dev relay terminates the domains written to fd 3; read-write, so
    # opening the FIFO does not wait for its reader.
    rm -f "$WORK/ctl"
    mkfifo "$WORK/ctl"
    exec 3<>"$WORK/ctl"
    RELAY_STDIN="$WORK/ctl" start_relay "dev-$transport" "$BIN/examples/dev_relay" "$API" "$PUB"

    named_client "named-$transport" "${flags[@]+"${flags[@]}"}"
    check "named myapp.localhost is served" wait_until 20 serves myapp.localhost
    check "secondary $SEC_HOST is served" wait_until 20 serves "$SEC_HOST"

    echo myapp.localhost >&3
    check "terminate is reported with its reason" wait_until 10 logged "named-$transport" \
        "rejected by relay: unauthorized: terminated"
    check "terminated myapp.localhost is no longer served" not_serves myapp.localhost
    check "terminate left the secondary served" serves "$SEC_HOST"
    # The client retries a rejection at its max backoff, 32s by default.
    check "myapp.localhost is served again after the backoff" wait_until 45 serves myapp.localhost
    stop "$CLIENT_PID"

    if [ -n "$OLD_CLIENT" ]; then
        hex_client "old-dev-$transport" "$OLD_CLIENT" "${flags[@]+"${flags[@]}"}"
        check "client at $OLD_REF on the dev relay: hex primary is served" wait_until 20 serves "$PRI_HOST"
        stop "$CLIENT_PID"
    fi
    exec 3>&-
    stop "$RELAY_PID"
done

echo "== $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
