#!/usr/bin/env bash
# Restore the candidate from the OCI archives on a native runner.
set -euo pipefail
out=$(realpath "${1:-dist/candidate}")
: "${ARCH:?set the expected native architecture}"
[[ ${2:-} == candidate || ${2:-compose} == compose ]]
scripts/release/check-manifests.sh "$out/image.tar" "$out/chart.tar" archive
for arch in amd64 arm64; do
  key=SBOM_${arch^^}
  file="$out/sbom-$arch.spdx.json"
  jq -e '.spdxVersion=="SPDX-2.3" and (.packages | length>0)' "$file" >/dev/null
  [[ $(jq -cS . "$file" | sha256sum | cut -d' ' -f1) == "${!key}" ]]
done
work=$(mktemp -d)
registry=$(docker run --detach --publish 127.0.0.1::5000 registry@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a)
trap 'docker rm -f "$registry" >/dev/null; rm -rf "$work"' EXIT
host=$(docker port "$registry" 5000/tcp)
curl --fail --silent --show-error --retry 10 --retry-delay 1 --retry-all-errors "http://$host/v2/" >/dev/null
oras cp --from-oci-layout "$out/image.tar@$DIGEST" --to-plain-http "$host/open-approval:under-test"
test "$(oras resolve --plain-http "$host/open-approval:under-test")" = "$DIGEST"
oras cp --from-oci-layout "$out/chart.tar@$CHART_DIGEST" --to-plain-http "$host/charts/open-approval:$VERSION"
test "$(oras resolve --plain-http "$host/charts/open-approval:$VERSION")" = "$CHART_DIGEST"
helm pull "oci://$host/charts/open-approval" --plain-http --version "$VERSION" --destination "$work"
export OA_CHART="$work/open-approval-$VERSION.tgz" OA_E2E_IMAGE="$host/open-approval@$DIGEST"
echo "$CHART_SHA  $OA_CHART" | sha256sum --strict -c -
docker pull "$OA_E2E_IMAGE"
expected=CONFIG_${ARCH^^}
test "$(docker image inspect "$OA_E2E_IMAGE" --format '{{.Os}}/{{.Architecture}}')" = "linux/$ARCH"
# Docker's containerd store reports the index ID, the classic store the native config.
docker image inspect "$OA_E2E_IMAGE" |
  jq -e --arg config "${!expected}" --arg index "$DIGEST" --arg ref "$OA_E2E_IMAGE" '
    .[0] | (.Id == $index or .Id == $config) and (.RepoDigests | index($ref) != null)' >/dev/null
go test -tags e2e -count=1 -timeout 20m -v ./e2e/ >"$work/compose" 2>&1 || {
  grep '^--- FAIL:' "$work/compose" >&2 || true
  exit 1
}
grep -q '^--- PASS: TestStack_EveryOpenApprovalServiceRunsTheImageUnderTest ' "$work/compose"
test "$(grep -c '^--- PASS: TestAcceptance_' "$work/compose")" -eq 9
if grep -q -- '--- SKIP:' "$work/compose"; then exit 1; fi
if [[ ${2:-} == candidate ]]; then
  scripts/release/test-promotion.sh "$host" "$out"
  export OA_IMAGE="$OA_E2E_IMAGE" OA_VERSION="$VERSION"
  e2e/kubernetes/verify candidate
  if [[ -n ${OA_RECEIPT:-} ]]; then
    python3 scripts/release/acceptance.py stamp candidate
  else
    python3 scripts/release/acceptance.py observations >"$OA_RESULTS/observations.json"
  fi
fi
