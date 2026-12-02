#!/bin/sh
# Assembles loadable/signable extension folders from the shared companion source (Linux, macOS):
#   browser/dist/firefox  (Firefox, Manifest V2)   browser/dist/chromium (Chrome, Edge, Brave, Chromium, Manifest V3)
set -eu
root=$(cd "$(dirname "$0")" && pwd)
for b in firefox chromium; do
    out="$root/dist/$b"
    mkdir -p "$out"
    cp "$root/$b/manifest.json" "$root/companion.js" "$root/icon-48.png" "$root/icon-96.png" "$out/"
    echo "Built $out"
done
