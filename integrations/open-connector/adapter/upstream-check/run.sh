#!/usr/bin/env bash
# Type-checks the adapter against a patched Open Connector checkout whose
# dependencies are installed:  run.sh <checkout>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
checkout="${1:?usage: run.sh <checkout>}"
dest="$checkout/src/open-approval-adapter"
rm -rf "$dest"
mkdir -p "$dest"
cp "$here"/../src/*.ts "$here/hooks.check.ts" "$dest/"
cd "$checkout"
npx tsc -p src/tsconfig.json
