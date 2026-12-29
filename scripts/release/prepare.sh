#!/usr/bin/env bash
# Run from the repository root after GoReleaser. This stage needs no credentials.
set -euo pipefail
src=dist/goreleaser
out=${1:-dist/candidate}
mkdir "$out"
out=$(realpath "$out")
work=$(mktemp -d)
registry=
cleanup() {
  if [[ -n $registry ]]; then docker rm -f "$registry" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT

version=$(jq -er '.version' "$src/metadata.json")
commit=$(jq -er '.commit' "$src/metadata.json")
[[ $commit == "$(git rev-parse HEAD)" ]]
case ${GITHUB_REF:-local} in
  refs/tags/*)
    [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ && $GITHUB_REF == "refs/tags/v$version" ]] ||
      { echo 'Expected a matching vX.Y.Z tag' >&2; exit 1; }
    ;;
esac

# The GoReleaser archive names in checksums.txt differ from its build paths.
mkdir "$out/binaries" "$work/linux"
cp "$src/checksums.txt" "$out/binaries/"
for os in linux darwin; do
  for arch in amd64 arm64; do
    name="open-approval_${version}_${os}_${arch}"
    path=$(jq -er --arg name "$name" '.[] | select(.name == $name and .type == "Binary") | .path' "$src/artifacts.json")
    install -m 0555 "$path" "$out/binaries/$name"
    if [[ $os == linux ]]; then
      grep -q 'statically linked' <<<"$(file "$path")"
      cp "$path" "$work/linux/open-approval_linux_$arch"
    fi
  done
done
(cd "$out/binaries" && test "$(wc -l <checksums.txt)" -eq 4 && sha256sum --strict -c checksums.txt)

docker buildx build --target release --file Dockerfile --platform linux/amd64,linux/arm64 \
  --provenance=false --sbom=false \
  --annotation "index,manifest:org.opencontainers.image.source=https://github.com/homelab-0/open-approval" \
  --annotation "index,manifest:org.opencontainers.image.revision=$commit" \
  --annotation "index,manifest:org.opencontainers.image.licenses=Apache-2.0" \
  --output "type=oci,dest=$out/image.tar" "$work/linux"
tar -xf "$out/image.tar" -C "$work" index.json
digest=$(jq -er 'select(.manifests|length==1) | .manifests[0].digest' "$work/index.json")
oras manifest fetch --oci-layout "$out/image.tar@$digest" >"$work/index.json"
jq -e --arg sha "$commit" '.annotations["org.opencontainers.image.revision"]==$sha and (.manifests|length==2)' "$work/index.json" >/dev/null
for arch in amd64 arm64; do
  platform=$(jq -er --arg arch "$arch" '[.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch)] | select(length==1) | .[0].digest' "$work/index.json")
  oras manifest fetch --oci-layout "$out/image.tar@$platform" | jq -er --arg sha "$commit" \
    'select(.annotations["org.opencontainers.image.revision"]==$sha) | .config.digest' >"$work/config-$arch"
  docker run --rm --network none --tmpfs /tmp:mode=1777 -e HOME=/tmp --user "$(id -u):$(id -g)" -e SYFT_CHECK_FOR_APP_UPDATE=false \
    -v "$out/image.tar:/image.tar:ro" -v "$work:/report" \
    anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 \
    scan oci-archive:/image.tar --platform "linux/$arch" -o syft-json=/report/source.json \
    -o spdx-json >"$out/sbom-$arch.spdx.json"
  jq -e --arg digest "$platform" '.source.metadata.manifestDigest == $digest' "$work/source.json" >/dev/null
  jq -e '.spdxVersion == "SPDX-2.3" and (.packages | length > 0)' "$out/sbom-$arch.spdx.json" >/dev/null
done

# Helm may add timestamps to the manifest. Preserve the actual OCI manifest
# and layer from this private, loopback-only registry for later promotion.
helm lint --strict charts/open-approval
helm package charts/open-approval --version "$version" --app-version "$version" --destination "$out"
chart="$out/open-approval-$version.tgz"
helm template verify "$chart" --set gate.enabled=true >"$work/rendered.yaml"
test "$(grep -Fc "image: \"ghcr.io/homelab-0/open-approval:$version\"" "$work/rendered.yaml")" -eq 3
registry=$(docker run --detach --publish 127.0.0.1::5000 registry@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a)
host=$(docker port "$registry" 5000/tcp)
curl --fail --silent --show-error --retry 10 --retry-delay 1 --retry-all-errors "http://$host/v2/" >/dev/null
helm push "$chart" "oci://$host/charts" --plain-http
ref="$host/charts/open-approval:$version"
chart_digest=$(oras resolve --plain-http "$ref")
oras cp --from-plain-http --to-oci-layout "$host/charts/open-approval@$chart_digest" "$work/chart:$version"
tar -cf "$out/chart.tar" -C "$work/chart" blobs index.json oci-layout
chart_sha=$(sha256sum "$chart" | cut -d' ' -f1)
oras manifest fetch --oci-layout "$out/chart.tar@$chart_digest" |
  jq -e --arg hash "sha256:$chart_sha" '.layers[0].digest == $hash' >/dev/null
{
  echo "version=$version"
  echo "digest=$digest"
  echo "chart_digest=$chart_digest"
  echo "chart_sha=$chart_sha"
  jq -r '.manifests[] | select(.platform.os == "linux" and (.platform.architecture == "amd64" or .platform.architecture == "arm64")) | "\(.platform.architecture)=\(.digest)"' "$work/index.json"
  for arch in amd64 arm64; do
    echo "config_$arch=$(cat "$work/config-$arch")"
    echo "sbom_$arch=$(jq -cS . "$out/sbom-$arch.spdx.json" | sha256sum | cut -d' ' -f1)"
  done
  echo "source_sha=$commit"
  echo "build_attempt=${GITHUB_RUN_ATTEMPT:-0}"
  echo "checksums_sha=$(sha256sum "$out/binaries/checksums.txt" | cut -d' ' -f1)"
} | tee "$out/metadata.txt"
