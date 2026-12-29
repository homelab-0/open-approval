#!/usr/bin/env bash
# Exercise the real OCI writes with an isolated registry and a local draft stand-in.
set -euo pipefail
[[ $1 =~ ^127\.0\.0\.1:[0-9]+$ ]]
root=$(dirname "$(realpath "$0")")
out=$(realpath "$2")
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
cd "$temp"
export DOCKER_CONFIG="$temp" PATH="$temp:$PATH"
unset GH_TOKEN GITHUB_TOKEN
export IMAGE="localhost:${1##*:}/trial/image" CHART="localhost:${1##*:}/trial/chart"
export VERSION=1.2.3 GITHUB_REF=refs/tags/v1.2.3 GITHUB_REF_NAME=v1.2.3
export GITHUB_RUN_ID=7 GITHUB_SHA=commit GITHUB_REPOSITORY=example/demo GITHUB_STEP_SUMMARY=summary
export PROOF_ATTEMPT=2 GITHUB_RUN_ATTEMPT=2
export ID=1 EXPECTED_ASSETS=1,2,3,4,5,6,7,8
cat >gh <<'STUB'
#!/bin/sh
case "$*" in
  'api repos/example/demo/commits/v1.2.3 --jq .sha') echo commit ;;
  'api repos/example/demo/releases/1') echo '{"draft":true,"tag_name":"v1.2.3"}' ;;
  'api repos/example/demo/releases/1/assets') jq -n '[range(1;9)|{id:.,state:"uploaded"}]' ;;
  'api --method PATCH repos/example/demo/releases/1 -F draft=false --jq .html_url') touch published ;;
  *) exit 1 ;;
esac
STUB
chmod +x gh
oras push "$IMAGE:1.2" --artifact-type application/vnd.example.previous >/dev/null
old=$(oras resolve "$IMAGE:1.2")
unchanged() {
  [[ ! -f published && $(oras resolve "$IMAGE:1.2") == "$old" ]]
}

# Lose the first attempt after only the image was copied.
oras cp --from-oci-layout "$out/image.tar@$DIGEST" "$IMAGE:candidate-7"
if "$root/promote.sh" complete; then exit 1; fi
unchanged
"$root/promote.sh" stage "$out"
unchanged
# A changed draft and a substituted chart each block completion.
if PROOF_ATTEMPT=1 "$root/promote.sh" complete; then exit 1; fi
unchanged
if EXPECTED_ASSETS=1,2 "$root/promote.sh" complete; then exit 1; fi
unchanged
if CHART_DIGEST=$old "$root/promote.sh" complete; then exit 1; fi
unchanged
# Recover with the original candidate, even if one immutable version already exists.
oras tag "$IMAGE@$DIGEST" "$VERSION"
"$root/promote.sh" stage "$out"
unchanged
"$root/promote.sh" complete
test -f published
test "$(oras resolve "$IMAGE:1.2")" = "$DIGEST"
test "$(oras resolve "$IMAGE:$VERSION")" = "$DIGEST"
test "$(oras resolve "$CHART:$VERSION")" = "$CHART_DIGEST"
# A later patch prevents retrying an old release over it.
rm published
oras tag "$IMAGE@$old" 1.2.4 1.2
if "$root/promote.sh" complete; then exit 1; fi
unchanged
