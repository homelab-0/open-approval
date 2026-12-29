<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <img src="docs/brand/lockup-light.svg" alt="open-approval" width="360">
  </picture>
</p>

# open-approval

the AI approval system you have been looking for

## Try it

```sh
docker compose -f demo/compose.yaml up --build
```

This runs the whole loop on your laptop: an agent calls a fake CRM through the MCP Gate, and you approve or deny the call in the inbox. [demo/README.md](demo/README.md) walks through the three scenes.

## Deploy on Kubernetes

[Deploy Open Approval and the MCP Gate](docs/deployment.md) covers a clean Helm installation, OIDC enrollment, shared chat routing and how to verify who can approve each request. The inbox reads your display name from your sign-in provider. [Use Authentik or Entra ID for Admin and Reviewer roles](docs/deployment.md#use-identity-provider-roles) while keeping enrollment and action rules in Policy. Use a [completed release](https://github.com/homelab-0/open-approval/releases/latest) for installation.

Run the [dedicated Runtime proof with real SPIRE](docs/dedicated-proof.md) in disposable Kubernetes or [test native SPIFFE authentication](docs/workload-identity.md) locally. The optional [v2 operations](docs/protected-operations.md) support dedicated automation and [personal Runtimes with explicit consent](docs/protected-operations.md#pair-a-personal-runtime). Both still require action review. For interactive work, [verify each chat session](docs/interactive-sessions.md) and [confirm the originating Runtime through a shared Open Connector](docs/shared-gateway.md). Both paths are opt-in. Before enabling protected routes, review the [v0.2.0 upgrade and recovery steps](docs/upgrade-recovery.md) and [verify the signed release](docs/releases.md#verify-a-signed-report).

[Check identity evidence and withdraw access](docs/identity-evidence.md) in the Inbox, Agents and Activity pages.

[Rehearse upgrades and Helm rollback](docs/upgrade-recovery.md) before activating protected Integrations.

## Build a local image and Helm chart

With Docker Buildx and Helm installed, run `scripts/build-local.sh`. It loads a development image into Docker and writes a matching chart package under `dist/`. Nothing is pushed. See the [chart guide](charts/open-approval/README.md) for the database, Policy, OIDC and optional MCP Gate setup.

[Register Runtimes and upgrade existing installations](docs/runtime-registration.md) before enabling traffic. The service requires a verified credential ID on each Invocation. Read [Identity Recovery](docs/identity-recovery.md) for existing membership adoption, operator authorization and safe retries.

<a id="releases"></a>

## Release targets

The [release pipeline](docs/releases.md) prepares the following artifacts for a `vX.Y.Z` tag. Local builds are unsigned. Publication requires the Kubernetes acceptance suite.

- the image `ghcr.io/homelab-0/open-approval`, tagged `X.Y.Z` and `X.Y`, for linux/amd64 and linux/arm64. It runs the service (`serve`) and the MCP Gate (`gate`).
- the matching Helm chart `oci://ghcr.io/homelab-0/charts/open-approval`, version `X.Y.Z`.
- raw linux and darwin binaries for amd64 and arm64, with `checksums.txt`, on the [GitHub release](https://github.com/homelab-0/open-approval/releases).
- `acceptance.json` with the per-case results and its Cosign bundle `acceptance.json.sigstore.json`.

Each push to `main` targets an edge image tagged `sha-<short commit>`. The workflow avoids the `latest` tag. Version releases require the Kubernetes suite on native Linux amd64 and arm64 twice, first against the candidate and then against the signed artifacts in fresh clusters. [Verify the signed acceptance report and repeat the checks](docs/releases.md#verify-a-signed-report).

After publication, use Bash on Linux with ORAS, Cosign, GitHub CLI, jq, Helm and GNU coreutils. Start in a new private directory. Use a GitHub CLI login that can read the attestations. Keep registry credentials separate. Copy the full tag commit and both OCI digests from the trusted release workflow run, including the `sha256:` prefixes on the digests. Stop on any error or missing evidence. The example uses v0.1.0.

```bash
set -euo pipefail
umask 077
version=0.1.0
repo=homelab-0/open-approval
workflow=$repo/.github/workflows/release.yml
ref=refs/tags/v$version
image=ghcr.io/$repo
chart=ghcr.io/homelab-0/charts/open-approval
read -rp 'Release commit SHA > ' commit
read -rp 'Image index digest > ' image_digest
read -rp 'Chart manifest digest > ' chart_digest
[[ $commit =~ ^[0-9a-f]{40}$ ]]
[[ $image_digest =~ ^sha256:[0-9a-f]{64}$ && $chart_digest =~ ^sha256:[0-9a-f]{64}$ ]]
test "$(oras resolve "$image:$version")" = "$image_digest"
test "$(oras resolve "$chart:$version")" = "$chart_digest"
signer=(--certificate-oidc-issuer https://token.actions.githubusercontent.com
        --certificate-identity "https://github.com/$workflow@$ref")
provenance=(--repo "$repo" --signer-workflow "$workflow" --source-ref "$ref" --source-digest "$commit")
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

Confirm both `version` and `appVersion` match the image version. Download the operator binary for your machine. Change the suffix to `linux_arm64` for ARM Linux. Verify the signature on the checksum list, the selected file's checksum and its provenance before executing it.

```bash
binary=open-approval_${version}_linux_amd64
gh release download "v$version" --repo "$repo" --pattern "$binary" --pattern 'checksums.txt*'
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json "${signer[@]}"
expected=$(awk -v file="$binary" '$2==file {print $1}' checksums.txt)
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$expected"
gh attestation verify "$binary" "${provenance[@]}"
```

Continue with [database and cluster setup](docs/deployment.md#obtain-the-release). Edge images use the signing ref `refs/heads/main` and the corresponding push commit. They have no matching published chart.

## Development

You need Go (see `go.mod`) and Docker: the tests start Postgres in a container and fail, rather than skip, without it.

```sh
go test -race ./...                 # unit and in-process acceptance tests
go test -tags e2e -count=1 ./e2e/   # the end-to-end suite, on the Compose demo
go generate ./...                   # regenerate API types (oapi-codegen) and queries (sqlc)
go run ./cmd/open-approval token generate
```

The end-to-end suite builds and runs the Compose demo, so it can't run while the demo, or another run of the suite, does on the same Docker. `-count=1` keeps Go from reporting a cached pass without starting the stack. [docs/acceptance.md](docs/acceptance.md) maps each item of the MVP acceptance brief to the tests that prove it.

The Integration API's contract is [`api/openapi.yaml`](api/openapi.yaml).
