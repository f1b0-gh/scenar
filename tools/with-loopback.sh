#!/usr/bin/env bash
# Keep the emulator and its client together in a fresh loopback-only network.
set -euo pipefail

if [[ ${SCENAR_HOSTED_NETNS:-} == 1 ]]; then
    # Hosted Ubuntu blocks unprivileged UID mapping. Only set up the network
    # as root, then drop privileges before running any project code.
    exec sudo -n /usr/bin/unshare --net /bin/sh -eu -c '
        test "$SUDO_UID" -ne 0
        /usr/sbin/ip link set lo up
        exec /usr/bin/setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" \
            --clear-groups --no-new-privs -- "$@"
    ' with-loopback /usr/bin/env -i "PATH=$PATH" "HOME=$HOME" "$@"
fi

exec unshare --user --map-root-user --net bash -euo pipefail -c '
    ip link set lo up
    exec "$@"
' with-loopback "$@"
