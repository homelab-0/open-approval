#!/usr/bin/env bash
# No source checkout, candidate archives or registry login on the public runners.
set -euo pipefail
scripts=$(dirname "$(realpath "$0")")
tag=${STAGING_TAG:-$VERSION}
test "$(oras resolve "$IMAGE:$tag")" = "$DIGEST"
test "$(oras resolve "$CHART:$tag")" = "$CHART_DIGEST"
# Helm can name a digest pull after the digest instead of the version.
mkdir chart-pull
(cd chart-pull && helm pull "oci://$CHART@$CHART_DIGEST")
mv chart-pull/*.tgz "open-approval-$VERSION.tgz"
echo "$CHART_SHA  open-approval-$VERSION.tgz" | sha256sum --strict -c -
"$scripts/check-manifests.sh" "$IMAGE" "$CHART"
oras cp "$IMAGE@$DIGEST" --to-oci-layout pulled:verified

workflow="$GITHUB_REPOSITORY/.github/workflows/release.yml"
identity="https://github.com/$workflow@$GITHUB_REF"
invocation="https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT"
for ref in "$IMAGE@$DIGEST" "$CHART@$CHART_DIGEST" "$IMAGE@$AMD64" "$IMAGE@$ARM64"; do
  cosign verify "$ref" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "$identity" --certificate-github-workflow-sha "$GITHUB_SHA" |
    jq -e --arg digest "${ref#*@}" 'length>0 and all(.[]; .critical.image["docker-manifest-digest"]==$digest)' >/dev/null
done

# A valid older attestation for a reused manifest is insufficient. Compare the
# verified statement from this workflow attempt with the build's inventory.
statement() {
  local ref=$1 type=$2
  gh attestation verify "oci://$ref" --repo "$GITHUB_REPOSITORY" --deny-self-hosted-runners \
    --signer-workflow "$workflow" --signer-digest "$GITHUB_SHA" --source-ref "$GITHUB_REF" \
    --source-digest "$GITHUB_SHA" --predicate-type "$type" --format json |
    jq -ceS --arg run "$invocation" --arg name "${ref%@*}" --arg sha "${ref##*:}" --arg type "$type" '
      [.[] | .verificationResult | select(.signature.certificate.runInvocationURI==$run)
       | .statement | select(.predicateType==$type and
          any(.subject[]; .name==$name and .digest.sha256==$sha)) | .predicate] |
      select(length>0) | .[0]'
}
for ref in "$IMAGE@$DIGEST" "$CHART@$CHART_DIGEST"; do
  statement "$ref" https://slsa.dev/provenance/v1 >/dev/null
done
for arch in AMD64 ARM64; do
  inventory=SBOM_$arch
  verified=$(statement "$IMAGE@${!arch}" https://spdx.dev/Document/v2.3)
  jq -e '.spdxVersion=="SPDX-2.3" and (.packages|length>0)' <<<"$verified" >/dev/null
  [[ $(sha256sum <<<"$verified" | cut -d' ' -f1) == "${!inventory}" ]]
done
if [[ -n ${OA_RECEIPT:-} ]]; then python3 "$scripts/acceptance.py" stamp public; fi
