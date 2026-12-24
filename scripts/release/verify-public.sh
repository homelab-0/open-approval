#!/usr/bin/env bash
# Runs on a fresh runner with no checkout, candidate archives or registry login.
set -euo pipefail
test "$(oras resolve "$IMAGE:$VERSION")" = "$DIGEST"
test "$(oras resolve "$IMAGE:${VERSION%.*}")" = "$DIGEST"
test "$(oras resolve "$CHART:$VERSION")" = "$CHART_DIGEST"
oras cp "$IMAGE@$DIGEST" --to-oci-layout pulled:verified
helm pull "oci://$CHART" --version "$VERSION"
echo "$CHART_SHA  open-approval-$VERSION.tgz" | sha256sum --strict -c -

workflow="$GITHUB_REPOSITORY/.github/workflows/release.yml"
identity="https://github.com/$workflow@$GITHUB_REF"
provenance=(--repo "$GITHUB_REPOSITORY" --signer-workflow "$workflow" --source-ref "$GITHUB_REF" --source-digest "$GITHUB_SHA")
for ref in "$IMAGE@$DIGEST" "$CHART@$CHART_DIGEST" "$IMAGE@$AMD64" "$IMAGE@$ARM64"; do
  cosign verify "$ref" --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity "$identity"
done
for ref in "$IMAGE@$DIGEST" "$CHART@$CHART_DIGEST"; do
  gh attestation verify "oci://$ref" "${provenance[@]}"
done
for platform in "$AMD64" "$ARM64"; do
  gh attestation verify "oci://$IMAGE@$platform" "${provenance[@]}" --predicate-type https://spdx.dev/Document/v2.3
done
