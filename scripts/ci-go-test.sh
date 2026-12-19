#!/bin/sh
set -eu

# Doctor must rule out shared sockets. Unreadable same-user processes on
# the runner would make that proof impossible in the host network namespace.
# Only namespace setup runs as root. Restore the runner and setup-go PATH
# before executing any Go code, including test subprocesses.
exec sudo -n /usr/bin/unshare --net -- /bin/sh -ec '
    /usr/sbin/ip link set lo up
    exec /usr/bin/setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" \
        --init-groups --reset-env -- "$@"
' sh /usr/bin/env PATH="$PATH" GOTOOLCHAIN=local GOPROXY=off go test "$@"
