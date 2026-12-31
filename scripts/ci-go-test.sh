#!/bin/sh
set -eu

GO_BIN="${GO:-go}"

# On Darwin, run directly without Linux unshare/setpriv while preserving strict
# offline Go module settings.
if [ "$(uname -s)" = "Darwin" ]; then
    exec /usr/bin/env PATH="$PATH" GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$GO_BIN" test "$@"
fi

# Doctor must rule out shared sockets. Unreadable same-user processes on
# the runner would make that proof impossible in the host network namespace.
# Only namespace setup runs as root. Restore the runner and setup-go PATH
# before executing any Go code, including test subprocesses.
exec sudo -n /usr/bin/unshare --net -- /bin/sh -ec '
    /usr/sbin/ip link set lo up
    exec /usr/bin/setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" \
        --init-groups --reset-env -- "$@"
' sh /usr/bin/env PATH="$PATH" GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$GO_BIN" test "$@"
