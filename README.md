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

## Releases

Each `vX.Y.Z` tag publishes:

- the image `ghcr.io/homelab-0/open-approval`, tagged `X.Y.Z` and `X.Y`, for linux/amd64 and linux/arm64. It runs the service (`serve`) and the MCP Gate (`gate`).
- raw linux and darwin binaries, with `checksums.txt`, on the [GitHub release](https://github.com/homelab-0/open-approval/releases).

Every push to `main` also publishes an edge image tagged `sha-<short commit>`. No image is ever tagged `latest`. The end-to-end suite runs on each image before it is pushed.

Everything is signed by the release workflow, keyless, through Sigstore. To check that an image came from this repo's release workflow, verify its signature and its SLSA provenance:

```sh
cosign verify ghcr.io/homelab-0/open-approval:0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/homelab-0/open-approval/.github/workflows/release.yml@refs/tags/v0.1.0

gh attestation verify oci://ghcr.io/homelab-0/open-approval:0.1.0 \
  --repo homelab-0/open-approval \
  --signer-workflow homelab-0/open-approval/.github/workflows/release.yml
```

Each platform's image has an SPDX SBOM attested on it. Take the image's digest from `docker buildx imagetools inspect ghcr.io/homelab-0/open-approval:0.1.0`, then:

```sh
gh attestation verify oci://ghcr.io/homelab-0/open-approval@sha256:<digest> \
  --repo homelab-0/open-approval \
  --signer-workflow homelab-0/open-approval/.github/workflows/release.yml \
  --predicate-type https://spdx.dev/Document/v2.3
```

For a binary, verify the checksums' signature, then the binary's checksum and provenance:

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/homelab-0/open-approval/.github/workflows/release.yml@refs/tags/v0.1.0
sha256sum --check --ignore-missing checksums.txt

gh attestation verify open-approval_0.1.0_linux_amd64 \
  --repo homelab-0/open-approval \
  --signer-workflow homelab-0/open-approval/.github/workflows/release.yml
```

An edge image is signed from `main` instead, so its identity ends in `@refs/heads/main`.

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
