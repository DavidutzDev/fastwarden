#!/usr/bin/env bash
# Writes assets/licenses.txt, which the About page shows: every crate Fastwarden is
# built from with its license, the fonts and icons, and each license text once.
# Run it after dependencies change: nix develop -c tools/licenses.sh
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/texts"

cargo metadata --locked --format-version 1 > "$work/metadata"
cargo tree --locked -p fastwarden -p fastwarden-platform -e normal --prefix none --no-dedupe -f '{p}' |
  awk 'NF { sub(/^v/, "", $2); print $1 "\t" $2 }' | sort -u |
  grep -v '^fastwarden' > "$work/used"
jq -r '.packages[] | [.name, .version, .license // "see its license file", .manifest_path] | @tsv' \
  "$work/metadata" > "$work/packages"

# The same text comes with many crates. Each one is kept once, with its owners.
keep() {
  local hash
  hash=$(tr -d '\r' < "$2" | tr -s '[:space:]' ' ' | sha256sum | cut -c1-16)
  [ -e "$work/texts/$hash" ] || tr -d '\r' < "$2" | expand | sed 's/[[:space:]]*$//' > "$work/texts/$hash"
  echo "$1" >> "$work/texts/$hash.owners"
}

while IFS=$'\t' read -r name version; do
  awk -F'\t' -v n="$name" -v v="$version" '$1 == n && $2 == v { print; exit }' "$work/packages"
done < "$work/used" > "$work/found"

while IFS=$'\t' read -r name version _ manifest; do
  find "$(dirname "$manifest")" -maxdepth 1 -type f \
    \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'unlicense*' \) |
    sort | while read -r file; do keep "$name $version" "$file"; done
done < "$work/found"
keep "Inter, the font" assets/fonts/Inter-LICENSE.txt
keep "JetBrains Mono, the font" assets/fonts/JetBrainsMono-LICENSE.txt
keep "Phosphor Icons" assets/icons/LICENSE.txt

{
  echo "Fastwarden is built from these works."
  echo
  echo "Inter (OFL-1.1), JetBrains Mono (OFL-1.1), Phosphor Icons (MIT)"
  echo
  awk -F'\t' '{ print $1 " " $2 ", " $3 }' "$work/found"
  for owners in "$work"/texts/*.owners; do
    echo
    echo "------------------------------------------------------------------------"
    sort -u "$owners" | paste -sd, | sed 's/,/, /g' | fold -s -w 96
    echo
    cat "${owners%.owners}"
  done
} | fold -s -w 88 | sed 's/[[:space:]]*$//' | cat -s > assets/licenses.txt
wc -c assets/licenses.txt
