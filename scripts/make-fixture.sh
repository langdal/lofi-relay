#!/usr/bin/env bash
# Regenerate the Node importer's fixture from the real exporter.
#   scripts/make-fixture.sh /path/to/wine-collection/packages/relay/src/fixtures/lofi-export.tar
set -euo pipefail
out="${1:?usage: make-fixture.sh <output.tar>}"
cd "$(dirname "$0")/.."
log="$(npx vitest run --config vitest.fixture.config.ts --disable-console-intercept 2>&1)"
b64="$(printf '%s' "$log" | tr -d '\n ' | grep -o 'FIXTURE_BASE64:[A-Za-z0-9+/=]*:END' | head -1 | sed 's/^FIXTURE_BASE64://; s/:END$//')"
[ -n "$b64" ] || { echo "$log" >&2; echo "no fixture in output" >&2; exit 1; }
printf '%s' "$b64" | base64 -d > "$out"
echo "wrote $out ($(wc -c < "$out") bytes)"
