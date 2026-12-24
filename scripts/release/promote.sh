#!/usr/bin/env bash
# Promote by digest. The version and edge tags are immutable across retries.
set -euo pipefail
out=${1:-dist/candidate}
case "$GITHUB_REF" in
  refs/heads/main) tag="sha-${GITHUB_SHA:0:7}" ;;
  refs/tags/v*)
    [[ $GITHUB_REF == "refs/tags/v$VERSION" && $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
    tag=$VERSION ;;
  *) exit 1 ;;
esac

check_tag() {
  local current
  if current=$(oras resolve "$1" 2>&1); then
    if [[ $current != "$2" ]]; then
      echo "Refusing to replace $1 ($current) with $2" >&2
      exit 1
    fi
  elif [[ $current != *": not found" ]]; then
    echo "$current" >&2
    exit 1
  fi
}

check_tag "$IMAGE:$tag" "$DIGEST"
if [[ $tag == "$VERSION" ]]; then check_tag "$CHART:$tag" "$CHART_DIGEST"; fi
oras cp --from-oci-layout "$out/image.tar@$DIGEST" "$IMAGE:$tag"
test "$(oras resolve "$IMAGE:$tag")" = "$DIGEST"
echo "Published $IMAGE:$tag at $DIGEST" >>"$GITHUB_STEP_SUMMARY"
if [[ $tag == "$VERSION" ]]; then
  oras cp --from-oci-layout "$out/chart.tar@$CHART_DIGEST" "$CHART:$tag"
  test "$(oras resolve "$CHART:$tag")" = "$CHART_DIGEST"
  echo "Published $CHART:$tag at $CHART_DIGEST" >>"$GITHUB_STEP_SUMMARY"
  oras tag "$IMAGE@$DIGEST" "${VERSION%.*}"
  test "$(oras resolve "$IMAGE:${VERSION%.*}")" = "$DIGEST"
  echo "Updated $IMAGE:${VERSION%.*} at $DIGEST" >>"$GITHUB_STEP_SUMMARY"
fi
