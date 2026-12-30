#!/usr/bin/env bash
# tools/pictures/capture.sh DIR   takes the screenshots that the README's pictures
# are made of, in a private session with invented data. Needs `nix develop`,
# chromium and bubblewrap. Build first: cargo build -p fastwarden --features demo
set -euo pipefail
out=$(mkdir -p "${1:?usage: capture.sh DIR}" && cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
name=pictures dir=/run/user/$UID/fastwarden-dev-pictures
bash tools/session.sh $name down
SCREEN=2880x1800 bash tools/session.sh $name >/dev/null
trap 'bash tools/session.sh $name down' EXIT
( . "$dir/env"; swaymsg output HEADLESS-1 scale 2 >/dev/null )
export SHOTS=$out dir here

# drive THEME STEPS   with a keyboard that lasts, or the app sees it come and go.
drive() {
    timeout 90 bash tools/drive.sh $name "wtype -s 90000 & keys=\$!
        run --demo tour --background --language en --theme '$1'
        $2
        fastwarden --demo --quit; kill \$keys; sleep 1"
}

for theme in "Catppuccin Mocha" "Catppuccin Latte" "Cobalt" "Brass Light" \
    "Nord" "Gruvbox Light" "Rosé Pine"; do
    file=$(tr 'A-Zé ' 'a-ze-' <<<"${theme//é/e}")
    drive "$theme" "fastwarden --demo; sleep 2
        click 500 577; point 800 20; sleep 1; shot $file"
done

drive "Catppuccin Mocha" '
    setsid chromium --app="file://$here/sign-in.html" --user-data-dir="$dir/chromium" \
        --no-first-run --disable-sync --password-store=basic --ozone-platform=wayland \
        >"$dir/chromium.log" 2>&1 </dev/null & browser=$!
    sleep 8; fastwarden --demo --fill; sleep 2; shot fill
    key -k Escape; kill $browser; sleep 1'

# A server that knows the user "deploy", for a question with a real request in it.
mkdir -p "$dir/sshd" "$dir/home/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$dir/sshd/host"
echo "db1.atelier-nord.example $(cut -d' ' -f1,2 "$dir/sshd/host.pub")" >"$dir/home/.ssh/known_hosts"
grep -o 'ssh-ed25519 AAAA[^"]*' crates/app/src/demo/system.rs >"$dir/sshd/authorized"
cat >"$dir/sshd/passwd" <<END
root:x:0:0::/:/bin/sh
sshd:x:998:998::/:/bin/sh
deploy:x:$UID:$(id -g)::/:/bin/sh
END
cat >"$dir/sshd/config" <<END
Port 28222
ListenAddress 127.0.0.1
HostKey $dir/sshd/host
AuthorizedKeysFile $dir/sshd/authorized
StrictModes no
PidFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
END
bwrap --die-with-parent --unshare-pid --ro-bind / / --dev /dev --proc /proc --tmpfs /run/nscd \
    --ro-bind "$dir/sshd/passwd" "$(realpath /etc/passwd)" \
    "$(command -v sshd)" -D -e -f "$dir/sshd/config" >"$dir/sshd/log" 2>&1 </dev/null &
echo $! >"$dir/sshd.pid"
cat >"$dir/bashrc" <<END
PS1=\$'\e[1;35m~/atelier\e[0m \$ '
export SSH_AUTH_SOCK=$dir/fastwarden/demo/ssh-agent.sock
ssh() {
    command ssh -F none -o UserKnownHostsFile=$dir/home/.ssh/known_hosts \
        -o HostKeyAlias="\${1#*@}" -p 28222 -l "\${1%@*}" 127.0.0.1
}
clear
END
cat >"$dir/foot.ini" <<END
font=monospace:size=13
pad=28x24
[colors-dark]
background=181825
foreground=cdd6f4
regular5=cba6f7
bright5=cba6f7
END
drive "Catppuccin Mocha" '
    setsid foot -c "$dir/foot.ini" bash --noprofile --rcfile "$dir/bashrc" \
        >"$dir/foot.log" 2>&1 </dev/null & terminal=$!
    sleep 2; text "ssh deploy@db1.atelier-nord.example"; key -k Return
    sleep 2; shot ssh; kill $terminal'
