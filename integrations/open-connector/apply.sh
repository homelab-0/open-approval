#!/usr/bin/env bash
# Checks out Open Connector at a release tag and applies the patch series to it.
#
#   apply.sh <dir> [tag]
#
# <dir> must not exist. The tag defaults to the one pinned in UPSTREAM.
# Exits 2 when a patch doesn't apply, so a caller can tell drift from any
# other failure; the conflicting patch, and git am's account of it, are on
# stderr. OPEN_CONNECTOR_REPO overrides the repository cloned from.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dir="${1:?usage: apply.sh <dir> [tag]}"
pinned="$(tr -d '[:space:]' < "$here/UPSTREAM")"
tag="${2:-$pinned}"
repo="${OPEN_CONNECTOR_REPO:-https://github.com/oomol-lab/open-connector.git}"

if [[ -e "$dir" ]]; then
  echo "apply.sh: $dir already exists" >&2
  exit 1
fi

git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$tag" "$repo" "$dir"
cd "$dir"
# git am records the commits under the patches' own authors; the committer
# is a fixed identity, so the result is the same wherever it runs.
export GIT_COMMITTER_NAME="open-approval" GIT_COMMITTER_EMAIL="open-approval@users.noreply.github.com"
if [[ "$tag" != "$pinned" ]]; then
  # Each patch names the file versions it was made against: the pinned
  # release's, and those the patches before it produced. Applying the series
  # to the pinned release first puts them all at hand, so git am can merge
  # each patch three-way into another release instead of failing.
  target="$(git rev-parse HEAD)"
  git fetch --quiet --depth 1 origin tag "$pinned"
  git -c advice.detachedHead=false checkout --quiet "$pinned"
  git am --quiet "$here"/patches/*.patch
  git -c advice.detachedHead=false checkout --quiet "$target"
fi
git checkout --quiet -b open-approval
for patch in "$here"/patches/*.patch; do
  if ! git -c advice.mergeConflict=false am --quiet --3way "$patch" >&2; then
    # The conflicting hunks, cut short so they still fit in an issue; sed
    # reads the whole diff, so a long one can't end the script early.
    git --no-pager diff --diff-filter=U | sed -n '1,200p' >&2
    git am --abort >/dev/null 2>&1 || true
    echo "apply.sh: $(basename "$patch") does not apply to Open Connector $tag" >&2
    exit 2
  fi
done
echo "Applied $(ls "$here"/patches/*.patch | wc -l) patches to Open Connector $tag in $dir"
