#!/usr/bin/env bash
# Mockway v0.1.56 binds all interfaces. Run both processes with loopback only.
set -euo pipefail
if (( $# == 0 )); then
    echo "Usage: bash tools/with-mockway.sh COMMAND [ARG ...]" >&2
    exit 2
fi
binary=$(command -v "${MOCKWAY_BIN:-mockway}") || { echo "Mockway binary missing" >&2; exit 1; }
exec bash "$(dirname -- "$0")/with-loopback.sh" bash -euo pipefail -c '
    export SCENAR_TEST_MOCKWAY_PORT=8080
    binary=$1
    shift
    checksum=$(sha256sum "$binary")
    export SCENAR_MOCKWAY_SHA256=${checksum%% *}
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/scenar-mockway.XXXXXXXX")
    pid=
    cleanup() {
        if [[ -n $pid ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
        rm -f -- "$scratch/iam.sqlite"{,-journal,-wal,-shm}
        rmdir -- "$scratch"
    }
    trap cleanup EXIT
    TMPDIR="$scratch" "$binary" -db "$scratch/iam.sqlite" -port "$SCENAR_TEST_MOCKWAY_PORT" >/dev/null 2>&1 &
    pid=$!
    for attempt in {1..100}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Mockway failed to start. Check MOCKWAY_BIN." >&2
            exit 1
        fi
        if curl -q --noproxy "*" --max-time 1 --silent --fail http://127.0.0.1:8080/mock/state/iam >/dev/null; then
            "$@"
            exit 0
        fi
        sleep 0.05
    done
    echo "Timed out waiting for isolated Mockway." >&2
    exit 1
' with-mockway "$binary" "$@"
