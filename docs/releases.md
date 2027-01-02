# Release pipeline

The [Release workflow](../.github/workflows/release.yml) builds the raw binaries once with GoReleaser. The release target in the Dockerfile copies those Linux binaries into the nonroot image. The normal Dockerfile target still builds from the checkout. The image archive contains the multi-platform index and both platform manifests. Each Syft scan must identify its expected platform digest.

Helm packages the chart and writes it to an isolated loopback registry. The workflow saves that exact OCI manifest and verifies the digest of the packaged chart layer. Repackaging or repeating `helm push` can produce a different manifest. Publication copies both archives by digest.

Versioned releases pair image tags `X.Y.Z` and `X.Y` with Helm chart version `X.Y.Z`. The workflow publishes no `latest` image tag. Edge images use `sha-<short commit>`, the signing ref `refs/heads/main` and the corresponding push commit. They have no matching published chart.

## Verify release artifacts

Choose a [completed release](https://github.com/homelab-0/open-approval/releases/latest). From its successful [Release workflow run](https://github.com/homelab-0/open-approval/actions/workflows/release.yml), copy the tag, full commit SHA, image index digest and chart manifest digest. Include the `sha256:` prefixes. The chart manifest and the chart package have different digests.

Use Bash 4 or newer on Linux with ORAS, Cosign 3, GitHub CLI, jq, Helm and GNU coreutils. Sign in with GitHub CLI to read attestations. Use a new private directory, keep shell tracing off and run all three blocks in the same shell. Stop if any check fails.

Check the tag, the image index and the chart against the release commit and signing workflow.

```bash
set -euo pipefail
umask 077
repo=homelab-0/open-approval
workflow=$repo/.github/workflows/release.yml
image=ghcr.io/$repo
chart=ghcr.io/homelab-0/charts/open-approval
read -rp 'Release tag (vX.Y.Z) > ' tag
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
version=${tag#v}
ref=refs/tags/$tag
read -rp 'Release commit SHA > ' commit
read -rp 'Image index digest > ' image_digest
read -rp 'Chart manifest digest > ' chart_digest
[[ $commit =~ ^[0-9a-f]{40}$ ]]
[[ $image_digest =~ ^sha256:[0-9a-f]{64}$ && $chart_digest =~ ^sha256:[0-9a-f]{64}$ ]]
gh release view "$tag" --repo "$repo" --json tagName,isDraft,isPrerelease |
  jq -e --arg tag "$tag" '.tagName==$tag and (.isDraft|not) and (.isPrerelease|not)'
test "$(gh api "repos/$repo/commits/$tag" --jq .sha)" = "$commit"
test "$(oras resolve "$image:$version")" = "$image_digest"
test "$(oras resolve "$chart:$version")" = "$chart_digest"
signer=(--certificate-oidc-issuer https://token.actions.githubusercontent.com
        --certificate-github-workflow-sha "$commit"
        --certificate-identity "https://github.com/$workflow@$ref")
provenance=(--repo "$repo" --deny-self-hosted-runners
            --signer-workflow "$workflow" --signer-digest "$commit"
            --source-ref "$ref" --source-digest "$commit")
for artifact in "$image@$image_digest" "$chart@$chart_digest"; do
  cosign verify "$artifact" "${signer[@]}"
  gh attestation verify "oci://$artifact" "${provenance[@]}"
done
```

Verify the two signed platform manifests and the SPDX attestations. Check the downloaded chart bytes against the signed manifest's content layer. Keep the verified package for installation.

```bash
oras manifest fetch "$image@$image_digest" > index.json
for arch in amd64 arm64; do
  platform=$(jq -er --arg arch "$arch" '
    [.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch)]
    | select(length==1) | .[0].digest' index.json)
  cosign verify "$image@$platform" "${signer[@]}"
  gh attestation verify "oci://$image@$platform" "${provenance[@]}" \
    --predicate-type https://spdx.dev/Document/v2.3
done
package="open-approval-$version.tgz"
helm pull "oci://$chart" --version "$version"
layer=$(oras manifest fetch "$chart@$chart_digest" | jq -er '
  [.layers[] | select(.mediaType=="application/vnd.cncf.helm.chart.content.v1.tar+gzip")]
  | select(length==1) | .[0].digest')
test "sha256:$(sha256sum "$package" | cut -d' ' -f1)" = "$layer"
helm show chart "$package"
```

Confirm both `version` and `appVersion` match the image version. Download the operator binary for your Linux host. Verify the signature on the checksum list, the binary’s checksum and its provenance before running it.

```bash
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Unsupported Linux architecture" >&2; exit 1 ;;
esac
binary=open-approval_${version}_linux_${arch}
gh release download "$tag" --repo "$repo" --pattern "$binary" --pattern 'checksums.txt*'
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json "${signer[@]}"
expected=$(awk -v file="$binary" '$2==file {print $1}' checksums.txt)
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$expected"
gh attestation verify "$binary" "${provenance[@]}"
```

Keep `package`, `image_digest` and `binary` in this shell for [database and cluster setup](deployment.md#obtain-the-release). To check the signed Kubernetes results and repeat the installation on both platforms, [verify the signed report](#verify-a-signed-report).

## Local rehearsal

Use Go 1.27.5, GoReleaser v2.20.6, Docker with a docker-container Buildx builder, Docker Compose, Helm with OCI digest support, ORAS v1.5.0, jq, curl and GNU core utilities. For Kubernetes also install kubectl, Python 3.10+ and OpenSSL. Install kind with `go install sigs.k8s.io/kind@v0.32.0`. Ensure the Go binary directory is on PATH. Leave the Compose demo and e2e projects stopped. Run these commands from the repository root in Bash. Choose an unused output directory. GoReleaser cleans only `dist/goreleaser`.

```bash
set -euo pipefail
goreleaser check
goreleaser release --snapshot --clean --skip=publish,changelog
out=dist/candidate
scripts/release/prepare.sh "$out"
cat "$out/metadata.txt"
# Use the metadata generated by this build.
while IFS='=' read -r key value; do export "${key^^}=$value"; done < "$out/metadata.txt"
export GITHUB_REPOSITORY=homelab-0/open-approval GITHUB_SHA="$SOURCE_SHA"
export ARCH="$(go env GOHOSTARCH)" OA_RESULTS="$PWD/$out/observations"
scripts/release/test-images.sh "$out" candidate
```

The output contains `image.tar` and `chart.tar` in OCI format, an installable Helm `.tgz`, the two SPDX JSON files and four binaries under `binaries/` with `checksums.txt`. On native Linux amd64 or arm64 this rehearsal tests a digest pull and the packaged chart in a temporary registry, runs the native Compose suite and then runs the disposable Kubernetes scenarios. Omit `candidate` to exercise Compose alone on either native architecture. The archives are unsigned and stay local. A full local run writes the checked deltas to `$OA_RESULTS/observations.json`. This file cannot satisfy the workflow’s release checks.

## Publication gates

1. **Build once.** The [workflow](../.github/workflows/release.yml) archives one candidate and exports a [verifier](../scripts/release/bundle.sh) from the same commit. A release tag must match the GoReleaser version, chart version and app version.
2. **Test the candidate.** Separate native Linux amd64 and arm64 jobs check both OCI archives and SPDX inventories, run Compose, [rehearse partial publication](../scripts/release/test-promotion.sh) in a loopback registry, then exercise Kubernetes. Both results are mandatory, including on release-related pull requests. A push to `main` stops after signing and attesting the tested edge image at `sha-<short commit>`.
3. **Stage by digest.** On a version tag, the workflow copies both manifests under `candidate-<run ID>`. Treat staging tags as incomplete. Cosign signs the index, both platform manifests and the chart. GitHub attests the image and chart provenance and both platform inventories.
4. **Repeat from the registry.** Two new native runners receive only the checked verifier bundle. With an empty registry configuration, each [pulls by digest](../scripts/release/verify-public.sh), verifies the signatures, source commit, release workflow, run attempt, platform inventories and package bytes, then repeats all six Kubernetes scenarios.
5. **Verify the draft.** The workflow requires all four results from this attempt and 24 distinct disposable clusters. It signs `acceptance.json` and `checksums.txt`, downloads all eight draft assets, verifies their bytes and signatures, and checks provenance for all four binaries. Use the [release note labels](../.github/release.yml) for breaking changes and migrations.
6. **Promote.** The [final job](../scripts/release/promote.sh) rechecks the source tag, draft ID, asset IDs and staged digests. It tags the same image and chart `X.Y.Z`, resolves both anonymously, checks the draft again, advances and verifies the image's `X.Y` tag and publishes the draft. A retry cannot replace a different version digest or roll back a newer patch.

## Verify a signed report

Start with a completed release that includes `acceptance.json` and `acceptance.json.sigstore.json`. Get the tag, full commit SHA, run ID and successful attempt number from the trusted Release workflow. Use a clean checkout of that commit with its tags available. Repeat on each native Linux architecture with the tools above, Cosign 3 and GitHub CLI authenticated for reading attestations. No registry login is needed.

```bash
set -euo pipefail
read -rp 'Release tag including v > ' tag
read -rp 'Release commit SHA > ' commit
read -rp 'Release workflow run ID > ' run
read -rp 'Successful attempt number > ' attempt
test "$(git rev-parse HEAD)" = "$commit"
scripts/release/reproduce.sh "$tag" "$run" "$attempt"
```

The [reproduction command](../scripts/release/reproduce.sh) checks the report signature against the workflow, tag and commit. It reconstructs the verifier from Git and checks the report against that bundle, the supplied run and attempt, and the [expected cases](../scripts/release/effects.json). It then verifies the published artifacts and repeats the public installation in fresh clusters. An older release without these assets cannot provide this evidence.

The [report validator](../scripts/release/acceptance.py) accepts only the defined fields and case order. `target` identifies the source, build and verification attempts, OCI digests, native image configurations, chart bytes, inventories, checksums and verifier. Each `proofs` entry names a phase and architecture and includes tool versions, checks, hashed cluster identifiers and measured changes in requests, consumed Grants and provider calls. The report omits request content, identities, tokens, raw logs and session evidence.

Schema 2 adds seven counts to each activation step starting from v0.3.1. They cover Decisions, issued Grants, Policy and Grant Authorizations separately, dispatch claims, confirmed writes and credential provider calls. The remaining calls must reach the protected provider. Each provider returns a distinct read result. The [activation query](../e2e/kubernetes/activation_effects.sql) matches each Authorization to its audit records by ID, authority, identity, scope and digest before exporting counts. Earlier reviewed calls have a Grant and no separate claim event. The synthetic providers count every tool attempt, including a write with an uncertain outcome. Only a confirmed execution increments `executed_writes`.

In the v0.2.0 recovery suite, `calls` counts protected dispatches. Each compatibility step in that scenario separately requires one call to the compatibility provider. The [capacity measurements](capacity.md) run separately from these signed installation checks.

<a id="partial-publication"></a>

## Recover an interrupted publication

Record the run URL and attempt, tested digests, visible tags and failed check. Inspect the draft and verify public references independently with `oras resolve`. After recovery, [verify the published artifacts](#verify-release-artifacts).

- A failed, skipped or missing proof blocks release and rolling tag advancement. Keep the affected protected routes disabled. Use the previous completed release by digest and follow [upgrade recovery](upgrade-recovery.md) for installed systems.
- For a transient failure, **re-run all jobs** in the same workflow run while the `candidate` artifact is retained (14 days). The build restores those exact bytes. All four jobs must produce fresh evidence. A retry of failed jobs alone cannot reuse another attempt's proof. If the candidate is unavailable, stop and prepare a new version with new evidence.
- Inspect a partial draft before retrying. Matching binaries and checksums can stay. A previous attempt's report and bundle have different evidence. Preserve them for investigation and remove only that pair from the unpublished draft before a full retry. An unexpected asset, changed digest or changed tag needs investigation. Never overwrite a published release.
- Registry writes and GitHub publication are separate operations. A failure during the final writes can leave some tags visible while the release is still a draft. Compare every visible digest with the verified candidate. A retry can finish matching writes. Require the completed release and signed evidence before installation.

## Kubernetes verifier interface

The [candidate script](../scripts/release/test-images.sh) and [public runner](../.github/workflows/release.yml) supply the build metadata, native architecture and a fresh results directory alongside the installation inputs. `OA_VERSION` is the chart and app version, `OA_IMAGE` is a repository with the immutable index digest, and `OA_CHART` is the verified package path. Both release commands require the [dedicated SPIRE proof](dedicated-proof.md) on 1.16.1 and 1.17.0, the [shared Open Connector proof](shared-gateway.md#run-the-proof), the [v0.2.0 Helm recovery rehearsal](upgrade-recovery.md), the [v0.3.1 activation rehearsal](upgrade-recovery.md#activate-policy-dispatch) and the v1 compatibility scenario in that order. Each runs on a fresh kind cluster with a private kubeconfig and deletes its own cluster on exit. A missing or skipped scenario fails verification. For development, use `e2e/kubernetes/verify local` after `scripts/build-local.sh`. Append `dedicated`, `shared`, `recovery`, `activation` or `compatibility` to select a scenario. Run the dedicated proof first.

- `verify candidate` copies the tested index from the temporary loopback registry into the kind node and requires `imagePullPolicy: Never`.
- `verify public` runs after [artifact verification](../scripts/release/verify-public.sh) on a fresh runner with only the verifier bundle. The kubelet pulls the digest with `imagePullPolicy: Always`.

The verifier checks the host architecture, Kubernetes node, container runtime's digest and native configuration, and the running image of every expected service and Gate. It rejects missing or unready pods. Each scenario must pass its Go test and produce the expected observations.

The compatibility fixture uses pinned Dex, Open Connector, PostgreSQL and Python images. Dex issues separate OIDC sessions for the inbox and a small Go chat handler running in the test process. Kubernetes port forwards carry traffic to the private listeners. The chart mounts a disposable issuer CA from `oidc.caConfigMap`. Trust only an operator-controlled CA because this extends the service process's HTTPS trust. The cluster uses synthetic credentials and no production endpoints. External Ingress and a particular chat product are outside the test.

The [scenario](../e2e/kubernetes/scenario_test.go) checks the [operator verification steps](deployment.md#verify-the-deployed-route). It compares identities in the inbox against explicit expectations, checks provider dispatches including duplicate writes, and correlates Decisions, Authorizations and executed Outcomes in the Audit Trail. It requires both intentionally bad mappings to fail the comparison. It waits for persisted Policy acceptance or rejection before probing rollback. Connector discovery can lag Service creation. The suite retries discovery and handles an explicit pre-dispatch outage on a pending request after restart. It never retries a generic provider error as a write.

Read the sanitized scenario log and step summary. A nonzero candidate result blocks promotion and draft creation. Failure of public artifact verification or the clean installation leaves the draft incomplete. A local run against staged artifacts cannot establish public availability, signatures or provenance.

### Reading the v1 identity results

For a local development check of v1 alone, run `e2e/kubernetes/verify local compatibility`. This cannot establish release acceptance. The [read scenario](../e2e/kubernetes/effects_test.go) compares committed PostgreSQL rows with the Audit Trail and counts every `tools/call` at the synthetic provider, including rejected attempts. Discovery is excluded. Each line reports the change since the previous step. A missing observation, a restarted database or provider, or a disagreement between sources fails the run.

| Step | New requests | Grants consumed | Provider calls |
| --- | ---: | ---: | ---: |
| Alice requests the exact read | 1 | 0 | 0 |
| Alice waits or Sam approves | 0 | 0 | 0 |
| Bob presents a mismatched credential and connection before admission, while pending or after approval | 0 | 0 | 0 |
| Alice uses the original Grant | 0 | 1 | 1 |
| Bob's session uses Alice's entire valid route for a different read (`v1-read-misrouting-control`) | 1 | 0 | 0 |

The final row reproduces a known limitation of credential routing. The inbox attributes Bob's request to Alice even though the provider received no call. Passing this control means the verifier detected the error. The [protected release criteria](https://github.com/homelab-0/open-approval/issues/88#issuecomment-8170123948) require refusal with all three counts unchanged and no request or result disclosed.
