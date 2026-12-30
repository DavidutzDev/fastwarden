#!/usr/bin/env bash
# tools/drive.sh NAME 'steps'   uses the interface inside the private session
# NAME of session.sh. Steps are shell commands, with these helpers:
#   run ARGS    start target/debug/fastwarden        click X Y [right]
#   point X Y    drag X Y X Y    wheel AMOUNT
#   key ARGS    wtype, e.g. key -k Return        text WORDS
#   shot NAME   a picture in $SHOTS (default: the session's directory)
set -uo pipefail
name=${1:?usage: drive.sh NAME STEPS}
. "/run/user/$UID/fastwarden-dev-$name/env"
# Never the real desktop, whatever the env file says.
[ "$(basename "$XDG_RUNTIME_DIR")" = "fastwarden-dev-$name" ] || exit 9
PATH=$(cd "$(dirname "$0")/.." && pwd)/target/debug:$PATH
SHOTS=${SHOTS:-$XDG_RUNTIME_DIR}
screen=${SCREEN:-1440x900} # as for session.sh
run() { setsid fastwarden "$@" >>"$XDG_RUNTIME_DIR/fastwarden.log" 2>&1 </dev/null & sleep "${WAIT:-4}"; }
pointer=$XDG_RUNTIME_DIR/pointer
if ! kill -0 "$(cat "$pointer.pid" 2>/dev/null)" 2>/dev/null; then
    [ -p "$pointer" ] || mkfifo "$pointer"
    setsid python3 "$(dirname "$0")/pointer.py" "$pointer" ${screen/x/ } \
        >>"$XDG_RUNTIME_DIR/pointer.log" 2>&1 </dev/null &
    echo $! >"$pointer.pid"
    sleep 0.5
fi
mouse() { printf '%s\n' "$@" >"$pointer"; sleep 0.15; }
point() { mouse "move $1 $2"; }
click() { mouse "move $1 $2"; mouse "press ${3:-left}" "release ${3:-left}"; sleep 0.4; }
drag() { mouse "move $1 $2" press "move $((($1 + $3) / 2)) $((($2 + $4) / 2))" "move $3 $4" release; }
wheel() { mouse "wheel $1"; }
key() { wtype -s 100 "$@"; sleep 0.3; }
text() { wtype -s 100 "$*"; sleep 0.3; }
shot() { sleep 0.5; grim "$SHOTS/$1.png"; }
eval "${2:?steps}"
