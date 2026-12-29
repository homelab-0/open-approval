#!/usr/bin/env bash
# Run the native transport check against a verified upstream Linux amd64 build.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  1.16.1) sha=ee687fa253b43deab0c559390478a3973003ddbf95332eb2a32865ad83263bbd ;;
  1.17.0) sha=2ffa4098362be3206c59c6c9a3bea0a04ad16f72f69075e864c1559a3aafa318 ;;
  *) echo "Usage: $0 1.16.1|1.17.0" >&2; exit 2 ;;
esac
[[ "$(go env GOOS)/$(go env GOARCH)" == linux/amd64 ]] || {
  echo 'The pinned SPIRE archives require Linux amd64.' >&2
  exit 1
}
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
archive="spire-$1-linux-amd64-musl.tar.gz"
curl --fail --silent --show-error --location --retry 3 --proto '=https' \
  "https://github.com/spiffe/spire/releases/download/v$1/$archive" -o "$work/$archive"
(cd "$work" && printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -)
tar -xzf "$work/$archive" -C "$work" "spire-$1/bin/spire-server" "spire-$1/bin/spire-agent"
export PATH="$work/spire-$1/bin:$PATH"
go test -race -tags spiretest -count=1 -timeout=5m -v -run '^TestSPIRELocal$' ./internal/app | tee "$work/results"
# Compilation alone or a skipped test is not evidence of interoperability.
grep -q '^--- PASS: TestSPIRELocal ' "$work/results"
