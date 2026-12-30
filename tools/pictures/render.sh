#!/usr/bin/env bash
# tools/pictures/render.sh DIR   draws docs/images from the screenshots that
# capture.sh put into DIR. Needs `nix develop` and chromium.
set -euo pipefail
shots=$(cd "${1:?usage: render.sh DIR}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
images=$here/../../docs/images
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
draw() { # FILE SECTION LOOK HEIGHT
    HOME=$work chromium --headless --user-data-dir="$work/chromium" --allow-file-access-from-files \
        --hide-scrollbars --force-device-scale-factor=2 --default-background-color=00000000 \
        --window-size="1200,$4" --screenshot="$work/$1.png" \
        "file://$here/pictures.html#$2,$3,$shots" 2>/dev/null
    magick "$work/$1.png" -strip -define webp:method=6 -quality 90 "$images/$1.webp"
}
draw hero-dark hero dark 860
draw hero-light hero light 860
draw fill fill dark 580
draw ssh ssh dark 580
draw themes themes dark 750
ls -l "$images"
