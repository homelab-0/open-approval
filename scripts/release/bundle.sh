#!/usr/bin/env bash
# Export the synthetic callers and tests at the build commit. No server binary,
# local configuration, candidate image or package may enter the public runner.
set -euo pipefail
git archive --format=tar "${GITHUB_SHA:?}" \
  scripts/release/{verify-public.sh,check-manifests.sh,acceptance.py,effects.json} \
  e2e/kubernetes e2e/sharedprobe go.mod go.sum shared sessionauthority \
  internal/{api/gen,callinput,clock,protected,workload} >"$1"
