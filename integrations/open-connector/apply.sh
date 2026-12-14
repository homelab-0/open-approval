#!/usr/bin/env bash
# Checks out Open Connector at a release tag and applies the patch series to it.
#
#   apply.sh <dir> [tag]
#
# <dir> must not exist. The tag defaults to the one pinned in UPSTREAM.
# Exits 2 when a patch doesn't apply, so a caller can tell drift from any
# other failure; the conflicting patch is named on stderr.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dir="${1:?usage: apply.sh <dir> [tag]}"
tag="${2:-$(tr -d '[:space:]' < "$here/UPSTREAM")}"
repo="https://github.com/oomol-lab/open-connector.git"

if [[ -e "$dir" ]]; then
  echo "apply.sh: $dir already exists" >&2
  exit 1
fi

git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$tag" "$repo" "$dir"
cd "$dir"
git checkout --quiet -b open-approval
# git am records the commits under the patches' own authors; the committer
# is a fixed identity, so the result is the same wherever it runs.
export GIT_COMMITTER_NAME="open-approval" GIT_COMMITTER_EMAIL="open-approval@users.noreply.github.com"
for patch in "$here"/patches/*.patch; do
  if ! git am --quiet --3way "$patch" >/dev/null 2>&1; then
    git am --abort >/dev/null 2>&1 || true
    echo "apply.sh: $(basename "$patch") does not apply to Open Connector $tag" >&2
    exit 2
  fi
done
echo "Applied $(ls "$here"/patches/*.patch | wc -l) patches to Open Connector $tag in $dir"
