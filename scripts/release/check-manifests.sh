#!/usr/bin/env bash
# Use the same digest and source checks for local archives and anonymous pulls.
set -euo pipefail
shopt -s inherit_errexit
image=$1 chart=$2
flags=()
if [[ ${3:-} == archive ]]; then flags=(--oci-layout); fi
fetch() {
  local json
  [[ $2 =~ ^sha256:[a-f0-9]{64}$ ]]
  json=$(oras manifest fetch "${flags[@]}" "$1@$2")
  [[ $(printf %s "$json" | sha256sum | cut -d' ' -f1) == "${2#sha256:}" ]]
  printf %s "$json"
}
index=$(fetch "$image" "$DIGEST")
jq -e --arg sha "$GITHUB_SHA" --arg source "https://github.com/$GITHUB_REPOSITORY" '
  .annotations["org.opencontainers.image.revision"] == $sha and
  .annotations["org.opencontainers.image.source"] == $source and
  (.manifests | length == 2)' <<<"$index" >/dev/null
for arch in amd64 arm64; do
  platform=${arch^^} config=CONFIG_${arch^^}
  jq -e --arg arch "$arch" --arg id "${!platform}" '
    [.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch)] |
    length==1 and .[0].digest==$id' <<<"$index" >/dev/null
  fetch "$image" "${!platform}" |
    jq -e --arg sha "$GITHUB_SHA" --arg id "${!config}" '
      .annotations["org.opencontainers.image.revision"]==$sha and .config.digest==$id' >/dev/null
done
fetch "$chart" "$CHART_DIGEST" |
  jq -e --arg version "$VERSION" --arg layer "sha256:$CHART_SHA" '
    .annotations["org.opencontainers.image.version"]==$version and
    (.layers | length==1) and .layers[0].mediaType=="application/vnd.cncf.helm.chart.content.v1.tar+gzip" and
    .layers[0].digest==$layer' >/dev/null
