#!/usr/bin/env bash
# Retry a partial upload without overwriting a previous asset or public release.
set -euo pipefail
python3 scripts/release/acceptance.py verify
report_sha=$(sha256sum acceptance.json | cut -d' ' -f1)
cp acceptance.json dist/candidate/binaries/
cd dist/candidate/binaries
tag="v$VERSION"
echo "$CHECKSUMS_SHA  checksums.txt" | sha256sum --strict -c -
sha256sum --strict -c checksums.txt
for file in checksums.txt acceptance.json; do
  cosign sign-blob --yes --bundle="$file.sigstore.json" "$file"
done
if ! gh release view "$tag" --json databaseId >/dev/null 2>&1; then
  notes=()
  previous=$(git describe --tags --match 'v[0-9]*' --abbrev=0 HEAD^ 2>/dev/null || git hash-object -t tree /dev/null)
  if ! git diff --quiet "$previous" HEAD -- ':(top)internal/store/migrations'; then
    notes+=(--notes "Database migrations included. Review the operator upgrade instructions before installing.")
  fi
  gh release create "$tag" --draft --verify-tag --generate-notes --target "$GITHUB_SHA" "${notes[@]}"
fi
draft=$(gh release view "$tag" --json databaseId,isDraft,tagName,assets)
id=$(jq -er --arg tag "$tag" 'select(.isDraft and .tagName==$tag) | .databaseId' <<<"$draft")
echo "Draft $tag, release ID $id" >>"$GITHUB_STEP_SUMMARY"
echo "release_id=$id" >>"$GITHUB_OUTPUT"
files=(open-approval_* checksums.txt checksums.txt.sigstore.json acceptance.json acceptance.json.sigstore.json)
test "${#files[@]}" = 8
for asset in "${files[@]}"; do
  if ! jq -e --arg name "$asset" 'any(.assets[]; .name==$name)' <<<"$draft" >/dev/null; then
    gh release upload "$tag" "$asset"
  fi
done

# Verify the uploaded bytes as well as the build output. An earlier attempt
# may have produced a different valid keyless bundle for the same checksums.
assets=$(gh api "repos/$GITHUB_REPOSITORY/releases/$id/assets")
test "$(jq length <<<"$assets")" = 8
# A replacement upload gets a new asset ID. Remember the exact verified set
# so that a change before promotion cannot silently ship.
echo "asset_ids=$(jq -r 'map(.id) | sort | join(",")' <<<"$assets")" >>"$GITHUB_OUTPUT"
mkdir verified
for asset in "${files[@]}"; do
  asset_id=$(jq -er --arg name "$asset" '.[] | select(.name==$name and .state=="uploaded") | .id' <<<"$assets")
  gh api -H 'Accept: application/octet-stream' "repos/$GITHUB_REPOSITORY/releases/assets/$asset_id" >"verified/$asset"
done
cd verified
echo "$CHECKSUMS_SHA  checksums.txt" | sha256sum --strict -c -
echo "$report_sha  acceptance.json" | sha256sum --strict -c -
for file in checksums.txt acceptance.json; do
  cosign verify-blob "$file" --bundle "$file.sigstore.json" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-github-workflow-sha "$GITHUB_SHA" \
    --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@$GITHUB_REF"
done
sha256sum --strict -c checksums.txt
for binary in open-approval_*; do
  gh attestation verify "$binary" --deny-self-hosted-runners --signer-digest "$GITHUB_SHA" --repo "$GITHUB_REPOSITORY" --source-ref "$GITHUB_REF" \
    --source-digest "$GITHUB_SHA" --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" --format json |
    jq -e --arg run "https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT" \
      'any(.[]; .verificationResult.signature.certificate.runInvocationURI==$run)' >/dev/null
done
echo "attempt=$GITHUB_RUN_ATTEMPT" >>"$GITHUB_OUTPUT"
