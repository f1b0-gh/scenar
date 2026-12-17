#!/usr/bin/env bash
# Run a command and a disposable Floci 2.7.0 server on an isolated loopback.
set -euo pipefail
if (( $# == 0 )); then
    echo "Usage: bash tools/with-floci.sh COMMAND [ARG ...]" >&2
    exit 2
fi
root=$(dirname -- "$0")/..
binary=$(realpath -e "${FLOCI_BIN:-$root/.local/bin/floci}")
case $(uname -m) in
    x86_64) digest=ce417f693d03c28efb4f12048c3e60d48c14816d413e36a245c6e44624d8ecc1 ;;
    aarch64) digest=379c7f9f40c31bb267af87478d85caff659ae1fa77fd1523e83763bbbe5a97fa ;;
    *) echo "Unsupported Floci architecture" >&2; exit 1 ;;
esac
if [[ ! -x $binary || $(sha256sum "$binary") != "$digest  $binary" ]]; then
    echo "Expected the pinned executable Floci 2.7.0 release." >&2
    exit 1
fi
export SCENAR_FLOCI_SHA256=$digest
exec unshare --user --map-root-user --net bash -euo pipefail -c '
    ip link set lo up
    binary=$1
    shift
    export SCENAR_TEST_FLOCI_PORT=4566
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/scenar-floci-run.XXXXXXXX")
    pid=
    cleanup() {
        if [[ -n $pid ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
        rm -r -- "$scratch"
    }
    trap cleanup EXIT
    (
        cd "$scratch"
        exec env -i HOME="$PWD" TMPDIR="$PWD" PATH="$PATH" QUARKUS_HTTP_HOST=127.0.0.1 \
            FLOCI_DOCKER_DOCKER_HOST="unix://$PWD/disabled.sock" \
            FLOCI_STORAGE_PERSISTENT_PATH="$PWD/state" FLOCI_AUTH_VALIDATE_SIGNATURES=true \
            FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED=true \
            FLOCI_SERVICES_CLOUDTRAIL_FLUSH_INTERVAL_SECONDS=1 "$binary"
    ) >/dev/null 2>&1 &
    pid=$!
    for attempt in {1..150}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Floci failed to start." >&2
            exit 1
        fi
        if curl -q --noproxy "*" --max-time 1 --silent --fail http://127.0.0.1:4566/_floci/health >/dev/null; then
            "$@"
            exit 0
        fi
        sleep 0.1
    done
    echo "Timed out waiting for isolated Floci." >&2
    exit 1
' with-floci "$binary" "$@"
