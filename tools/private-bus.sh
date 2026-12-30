#!/usr/bin/env bash
# tools/private-bus.sh COMMAND   runs it with a D-Bus session of its own, for the
# tests. The configuration comes from the dbus package in use, because a system
# without D-Bus in /etc, such as a CI runner, has none for it.
set -euo pipefail
package=$(dirname "$(dirname "$(readlink -f "$(command -v dbus-run-session)")")")
exec dbus-run-session --config-file="$package/share/dbus-1/session.conf" -- "$@"
