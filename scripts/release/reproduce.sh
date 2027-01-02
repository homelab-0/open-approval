#!/usr/bin/env bash
# Run from the trusted release checkout on each native Linux architecture.
set -euo pipefail
umask 077
if [[ $# != 3 || ! $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || ! $2 =~ ^[1-9][0-9]*$ || ! $3 =~ ^[1-9][0-9]*$ ]]; then
  echo 'usage: scripts/release/reproduce.sh vX.Y.Z run-id attempt' >&2
  exit 2
fi
export VERSION="${1#v}" GITHUB_RUN_ID="$2" GITHUB_RUN_ATTEMPT="$3"
export GITHUB_REPOSITORY=homelab-0/open-approval GITHUB_REF="refs/tags/$1" GITHUB_EVENT_NAME=push
GITHUB_SHA=$(git rev-parse --verify HEAD)
ARCH=$(go env GOHOSTARCH)
export GITHUB_SHA ARCH
test "$(git rev-parse --verify "$GITHUB_REF^{commit}")" = "$GITHUB_SHA"
export IMAGE="ghcr.io/$GITHUB_REPOSITORY" CHART=ghcr.io/homelab-0/charts/open-approval
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
scripts/release/bundle.sh "$tmp/verifier.tar"
cd "$tmp"
gh release download "$1" --repo "$GITHUB_REPOSITORY" --pattern 'acceptance.json*'
cosign verify-blob acceptance.json --bundle acceptance.json.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha "$GITHUB_SHA" \
  --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@$GITHUB_REF"

VERIFIER_SHA=$(sha256sum verifier.tar | cut -d' ' -f1)
jq -e '.schema == 2' acceptance.json >/dev/null
BUILD_ATTEMPT=$(jq -er .target.build_attempt acceptance.json)
export VERIFIER_SHA BUILD_ATTEMPT
for field in digest chart_digest chart_sha amd64 arm64 config_amd64 config_arm64 sbom_amd64 sbom_arm64 checksums_sha; do
  value=$(jq -er --arg key "$field" '.target.artifacts[$key]' acceptance.json)
  export "${field^^}=$value"
done
tar -xf verifier.tar
python3 scripts/release/acceptance.py verify
unset STAGING_TAG
export DOCKER_CONFIG="$tmp/empty" OA_RESULTS="$tmp/observations" OA_RECEIPT="$tmp/verified.json"
mkdir "$DOCKER_CONFIG"
scripts/release/verify-public.sh
export OA_VERSION="$VERSION" OA_IMAGE="$IMAGE@$DIGEST" OA_CHART="$tmp/open-approval-$VERSION.tgz"
e2e/kubernetes/verify public
python3 scripts/release/acceptance.py collect public
echo "Verified signed $1 and reproduced the Linux $ARCH proof."
