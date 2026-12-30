#!/usr/bin/env bash
# tools/session.sh NAME [down]   a private headless Sway with its own home,
# runtime directory and session bus, so nothing reaches the real desktop.
# Then: `. $XDG_RUNTIME_DIR/fastwarden-dev-NAME/env`
set -euo pipefail
name=${1:?usage: session.sh NAME [down]}
dir=/run/user/$UID/fastwarden-dev-$name
if [ "${2:-}" = down ]; then
    for file in "$dir"/*.pid; do [ -f "$file" ] && kill "$(cat "$file")" 2>/dev/null || true; done
    rm -rf "$dir"
    exit 0
fi
[ -f "$dir/env" ] && { echo ". $dir/env"; exit 0; }
mkdir -p "$dir"/{home,config,data,state,cache}
chmod 700 "$dir"
cat >"$dir/sway.conf" <<CONF
output HEADLESS-1 resolution ${SCREEN:-1440x900} position 0,0 bg #303446 solid_color
default_border none
xwayland disable
CONF
{
    echo "export XDG_RUNTIME_DIR=$dir HOME=$dir/home XDG_CONFIG_HOME=$dir/config"
    echo "export XDG_DATA_HOME=$dir/data XDG_STATE_HOME=$dir/state XDG_CACHE_HOME=$dir/cache"
    echo "export DBUS_SESSION_BUS_ADDRESS=unix:path=$dir/bus XDG_CURRENT_DESKTOP=sway"
    echo "unset DISPLAY WAYLAND_DISPLAY HYPRLAND_INSTANCE_SIGNATURE SSH_AUTH_SOCK"
} >"$dir/env"
. "$dir/env"
setsid dbus-daemon --session --nofork --address="unix:path=$dir/bus" >"$dir/bus.log" 2>&1 </dev/null &
echo $! >"$dir/bus.pid"
WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 setsid sway -c "$dir/sway.conf" >"$dir/sway.log" 2>&1 </dev/null &
echo $! >"$dir/sway.pid"
for _ in $(seq 100); do
    socket=$(cd "$dir" && ls wayland-? 2>/dev/null | head -n1 || true)
    ipc=$(ls "$dir"/sway-ipc.*.sock 2>/dev/null | head -n1 || true)
    [ -n "$socket" ] && [ -n "$ipc" ] && break
    sleep 0.1
done
[ -n "${socket:-}" ] || { tail "$dir/sway.log" >&2; exit 1; }
echo "export WAYLAND_DISPLAY=$socket SWAYSOCK=$ipc" >>"$dir/env"
echo ". $dir/env"
