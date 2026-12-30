#!/usr/bin/env bash
# tools/server.sh NAME PORT [down]   a throwaway Vaultwarden on localhost.
set -euo pipefail
name=${1:?usage: server.sh NAME PORT [down]}
port=${2:?usage: server.sh NAME PORT [down]}
dir=/run/user/$UID/fastwarden-server-$name
if [ "${3:-}" = down ]; then
    kill "$(cat "$dir/pid")" 2>/dev/null || true
    rm -rf "$dir"
    exit 0
fi
mkdir -p "$dir/data"
chmod 700 "$dir"
DATA_FOLDER=$dir/data ROCKET_ADDRESS=127.0.0.1 ROCKET_PORT=$port DOMAIN=http://localhost:$port \
    WEB_VAULT_ENABLED=false SIGNUPS_ALLOWED=true I_REALLY_WANT_VOLATILE_STORAGE=true \
    setsid vaultwarden >"$dir/log" 2>&1 </dev/null &
echo $! >"$dir/pid"
for _ in $(seq 100); do
    curl -sf "http://localhost:$port/alive" >/dev/null && { echo "http://localhost:$port"; exit 0; }
    sleep 0.1
done
tail "$dir/log" >&2
exit 1
