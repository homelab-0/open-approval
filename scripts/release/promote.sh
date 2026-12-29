#!/usr/bin/env bash
# Stage by run ID. Only the final job may bind release versions or move X.Y.
set -euo pipefail
# GitHub can retry a failed job while reusing earlier successful dependencies.
[[ ${PROOF_ATTEMPT:?} == "${GITHUB_RUN_ATTEMPT:?}" ]]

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

case "$GITHUB_REF" in
  refs/heads/main)
    [[ $1 == stage ]]
    tag="sha-${GITHUB_SHA:0:7}" ;;
  refs/tags/v*)
    [[ $GITHUB_REF == "refs/tags/v$VERSION" && $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
    tag="candidate-${GITHUB_RUN_ID:?}"
    check_tag "$IMAGE:$VERSION" "$DIGEST"
    check_tag "$CHART:$VERSION" "$CHART_DIGEST" ;;
  *) exit 1 ;;
esac

if [[ $1 == stage ]]; then
  out=${2:-dist/candidate}
  check_tag "$IMAGE:$tag" "$DIGEST"
  if [[ $GITHUB_REF == refs/tags/* ]]; then check_tag "$CHART:$tag" "$CHART_DIGEST"; fi
  oras cp --from-oci-layout "$out/image.tar@$DIGEST" "$IMAGE:$tag"
  test "$(oras resolve "$IMAGE:$tag")" = "$DIGEST"
  echo "Staged $IMAGE:$tag at $DIGEST" >>"$GITHUB_STEP_SUMMARY"
  if [[ $GITHUB_REF == refs/tags/* ]]; then
    oras cp --from-oci-layout "$out/chart.tar@$CHART_DIGEST" "$CHART:$tag"
    test "$(oras resolve "$CHART:$tag")" = "$CHART_DIGEST"
    echo "Staged $CHART:$tag at $CHART_DIGEST" >>"$GITHUB_STEP_SUMMARY"
  fi
  exit 0
fi

[[ $1 == complete && $GITHUB_REF_NAME == "v$VERSION" && $ID =~ ^[1-9][0-9]*$ ]]
endpoint="repos/$GITHUB_REPOSITORY/releases/$ID"
check_draft() {
  test "$(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_REF_NAME" --jq .sha)" = "$GITHUB_SHA"
  gh api "$endpoint" | jq -e --arg tag "$GITHUB_REF_NAME" '.draft and .tag_name==$tag' >/dev/null
  gh api "$endpoint/assets" | jq -e --arg expected "$EXPECTED_ASSETS" '
    length==8 and all(.[]; .state=="uploaded") and (map(.id)|sort|join(","))==$expected' >/dev/null
}
check_draft
test "$(oras resolve "$IMAGE:$tag")" = "$DIGEST"
test "$(oras resolve "$CHART:$tag")" = "$CHART_DIGEST"
# Tag workflows are serialized. A later retry of an older patch must not
# downgrade a minor series which has already advanced.
minor=${VERSION%.*}
latest=$(oras repo tags "$IMAGE" | awk -F. -v m="$minor" 'NF==3 && $1"."$2==m && $3~/^[0-9]+$/ {print $3}' | sort -n | tail -1)
[[ -z $latest || $latest -le ${VERSION##*.} ]]
oras tag "$CHART@$CHART_DIGEST" "$VERSION"
oras tag "$IMAGE@$DIGEST" "$VERSION"
anonymous=$(mktemp -d)
trap 'rm -rf "$anonymous"' EXIT
test "$(DOCKER_CONFIG="$anonymous" oras resolve "$CHART:$VERSION")" = "$CHART_DIGEST"
test "$(DOCKER_CONFIG="$anonymous" oras resolve "$IMAGE:$VERSION")" = "$DIGEST"
check_draft
oras tag "$IMAGE@$DIGEST" "$minor"
test "$(DOCKER_CONFIG="$anonymous" oras resolve "$IMAGE:$minor")" = "$DIGEST"
echo "Verified $VERSION and $minor at $DIGEST with chart $CHART_DIGEST" >>"$GITHUB_STEP_SUMMARY"
gh api --method PATCH "$endpoint" -F draft=false --jq .html_url >> "$GITHUB_STEP_SUMMARY"
