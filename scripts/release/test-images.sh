#!/usr/bin/env bash
# Restore the candidate from the OCI archives on a native runner.
set -euo pipefail
out=$(realpath "${1:-dist/candidate}")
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
go test -tags e2e -count=1 -timeout 20m ./e2e/
if [[ ${2:-} == candidate ]]; then
  export OA_IMAGE="$OA_E2E_IMAGE" OA_VERSION="$VERSION"
  e2e/kubernetes/verify candidate
fi
