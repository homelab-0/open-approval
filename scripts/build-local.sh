#!/usr/bin/env bash
# Build a matching local image and chart without contacting a registry to publish.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=charts/open-approval
base=$(awk '$1 == "version:" {print $2}' "$chart/Chart.yaml")
version="${base}.g$(git rev-parse --short HEAD)"
image="ghcr.io/homelab-0/open-approval:$version"
mkdir -p dist
helm lint --strict "$chart"
docker buildx build --load --tag "$image" .
docker run --rm --network none "$image" help >/dev/null
helm package "$chart" --version "$version" --app-version "$version" --destination dist
package="dist/open-approval-$version.tgz"
helm template verify "$package" --set gate.enabled=true >"dist/rendered-$version.yaml"
test "$(grep -Fc "image: \"$image\"" "dist/rendered-$version.yaml")" = 3
printf 'Local image %s\nChart %s\n' "$image" "$package"
