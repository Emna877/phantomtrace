#!/usr/bin/env bash
# Builds the browser demo: the web console with its Go server, demo ledger and
# chaincode rules compiled to WebAssembly. The output is a static site.
# Usage: ./scripts/build_web_demo.sh [outdir]      (default: site/)
#        then serve it, e.g.  python3 -m http.server -d site 8000
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$ROOT/site}

rm -rf "$OUT"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd) # absolute: the Go build below runs from ui/
(cd "$ROOT/ui" && GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$OUT/phantomtrace.wasm" .)

GOROOT=$(go env GOROOT)
EXEC="$GOROOT/lib/wasm/wasm_exec.js" # Go 1.24 and later
[ -f "$EXEC" ] || EXEC="$GOROOT/misc/wasm/wasm_exec.js"
cp "$EXEC" "$OUT/"
cp "$ROOT"/ui/static/*.png "$OUT/"

# GitHub Pages lets browsers cache files for 10 minutes: a fingerprint of the
# build in every script URL makes a new page never run a cached old module
V=$(cat "$OUT/phantomtrace.wasm" "$OUT/wasm_exec.js" "$ROOT/ui/web/wasm-loader.js" | sha256sum | cut -c1-12)
sed "s/phantomtrace\.wasm\"/phantomtrace.wasm?v=$V\"/" "$ROOT/ui/web/wasm-loader.js" > "$OUT/wasm-loader.js"
grep -q "?v=$V" "$OUT/wasm-loader.js" || { echo "could not version the module URL in wasm-loader.js" >&2; exit 1; }

# the page itself, with the two loader scripts in front of its own script
sed "0,/^<script>\$/s//<script src=\"wasm_exec.js?v=$V\"><\/script>\n<script src=\"wasm-loader.js?v=$V\"><\/script>\n<script>/" \
  "$ROOT/ui/static/index.html" > "$OUT/index.html"
grep -q 'wasm-loader.js' "$OUT/index.html" || { echo "could not insert the loader into index.html" >&2; exit 1; }

touch "$OUT/.nojekyll"
du -sh "$OUT"/*
