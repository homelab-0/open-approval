<h1 align="center">
  <img src="docs/brand/mark.svg" width="56" height="56" alt=""><br>
  Open Approval
</h1>

<p align="center">
  <strong>Review AI tool calls before they run.</strong>
</p>

<p align="center">
  <a href="https://github.com/homelab-0/open-approval/releases/latest"><img src="https://img.shields.io/github/v/release/homelab-0/open-approval?label=release&amp;color=6956cf" alt="Latest release"></a>
  <a href="https://github.com/homelab-0/open-approval/actions/workflows/ci.yml"><img src="https://github.com/homelab-0/open-approval/actions/workflows/ci.yml/badge.svg?branch=main" alt="Continuous integration on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/homelab-0/open-approval?color=596e7d" alt="Apache License 2.0"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#connect-an-agent">Integrations</a> ·
  <a href="#deploy-on-kubernetes">Deploy</a> ·
  <a href="#contributing">Contribute</a>
</p>

Open Approval is a **self-hosted service** for deciding which tools AI agents can use and who can approve each call. Allow routine lookups, ask for approval on changes and block sensitive exports. Review requests in the web inbox or through a [linked Discord account](demo/README.md#discord).

![An agent calls the MCP Gate. The Gate checks with Open Approval, which applies Policy and collects any required reviews. Only an authorized call reaches the MCP server.](docs/approval-flow.svg)

<a id="try-it"></a>

## Quick start

Approve one edit in a local demo CRM. You need Git, Docker Engine 26+ and Docker Compose v2+. The demo includes a sign-in provider and a scripted agent that runs without a model API key.

If you’ve run the demo before, a recent denial can still block the same edit, even in a new clone. To start fresh, [reset the demo](demo/README.md#start-again) from the repository root. This deletes the demo database and seeded tokens.

```sh
git clone https://github.com/homelab-0/open-approval.git &&
  cd open-approval/demo &&
  docker compose up -d --build
```

Sign in to the [local inbox](http://localhost:8080) as `alice@example.com` with password `demo`. Ask Alice’s assistant to update Dana’s email.

```sh
docker compose run --rm agent \
  alice-assistant contacts.update '{
    "id": "c-1",
    "email": "dana.whitfield@example.com"
  }'
```

1. Refresh the inbox and open `fakecrm.contacts.update`. Check the assistant, contact ID and new address.
2. Keep **Just this call** selected and click **Approve**. The agent waits 20 seconds. If it printed a request link, rerun the command after approval.
3. Confirm one update in the [CRM change log](http://localhost:8001). Repeat the command to see a new request. Choose **Deny** and the log stays unchanged.

Run `docker compose down` in the same directory to stop and keep the database. The [demo guide](demo/README.md) covers time-limited access and a second assistant.

## How it works

The **MCP Gate** sits between your agent and a Model Context Protocol (MCP) server. A backend that controls tool execution can also call the [v1 Integration API](api/openapi.yaml) directly.

1. **Request.** Each agent backend has a registered identity called a **Runtime**. Open Approval checks its request against your [Policy](docs/adr/0002-declarative-most-restrictive-policy.md). If no rule matches, the request is denied.
2. **Review.** By default, Policy names the Reviewers. They see the Runtime and whom it represents. An [explicit rule on an enrolled Runtime](examples/policy-dispatch/README.md) can allow a specific action without interrupting a person.
3. **Execute.** Approval creates a **Grant** for one exact call (including its arguments) or for repeated use over a limited time. The service checks each call against current Policy and records the Grant or exact rules that authorized it.

In **Activity**, follow the [Audit Trail](docs/identity-evidence.md#trace-the-result) to see what authorized a write and what the Gate reported after execution.

> [!IMPORTANT]
> An agent with a direct path to the same tool can bypass review. [Restrict the protected server and its credentials to the Gate](docs/deployment.md#protect-the-trust-boundaries).

## Connect an agent

The demo uses one token per Runtime. To verify the calling workload, configure [SPIFFE mutual TLS](docs/workload-identity.md) between the agent and the Gate, and between the Gate and the [protected v2 API](api/protected-v2.md).

| Use case | How Open Approval identifies the requester |
| --- | --- |
| [Existing MCP client](demo/README.md#point-a-real-mcp-client-at-the-gate) | The Gate maps a token to a [registered Runtime](docs/runtime-registration.md). A token alone cannot verify the workload or chat session. |
| [Dedicated personal agent](docs/protected-operations.md#pair-a-personal-runtime) | An administrator assigns a verified workload to a person, who accepts the scope and duration in **Agents**. |
| [Unattended automation](docs/protected-operations.md#configure-the-service) | A registered workload runs without a user assignment. Policy names its Reviewers. |
| [Shared Open Connector](docs/shared-gateway.md) | The Runtime independently confirms the exact call. A [Session Authority](docs/interactive-sessions.md) verifies the originating chat session. |

**Personal consent allows an agent to request access.** Direct personal actions also require separate consent for the exact scope. You can [narrow access, withdraw consent or revoke a Grant](docs/identity-evidence.md#choose-what-to-stop).

## Deploy on Kubernetes

Start with a [published release](https://github.com/homelab-0/open-approval/releases/latest), PostgreSQL 15+ and an OpenID Connect (OIDC) provider.

1. [Verify the image, chart and operator binary](docs/releases.md#verify-release-artifacts). Pin the verified image digest.
2. [Install with Helm](docs/deployment.md) and configure the [chart values](charts/open-approval/README.md#values). Your OIDC profile supplies your display name in the inbox. You can map Admin and Reviewer roles from [Authentik or Microsoft Entra ID](docs/deployment.md#use-identity-provider-roles). Policy controls enrollment and review rules.
3. [Verify the deployed route](docs/deployment.md#verify-the-deployed-route) with separate identities before routing real calls.

**Before upgrading**, read [upgrade and recovery](docs/upgrade-recovery.md). Once you register a protected Integration, it requires API v2 and workload identity even after a Helm rollback. If you’re changing sign-in providers, follow [Identity Recovery](docs/identity-recovery.md).

**Upgrading to v0.4.0?** Reviewed access remains the default. [Activating Policy dispatch](docs/upgrade-recovery.md#activate-policy-dispatch) for the first Runtime permanently changes the minimum compatible service for the entire database. Rehearse the upgrade and recovery in isolation first.

<a id="release-targets"></a>

## Releases

| Artifact | Location |
| --- | --- |
| Service and MCP Gate · Linux amd64 and arm64 | `ghcr.io/homelab-0/open-approval` |
| OCI Helm chart | `oci://ghcr.io/homelab-0/charts/open-approval` |
| Linux and macOS binaries · amd64 and arm64 | [Downloads, checksums and signatures](https://github.com/homelab-0/open-approval/releases/latest) |

The [release workflow](docs/releases.md#publication-gates) tests both the candidate and the signed public artifacts in fresh Kubernetes clusters on native amd64 and arm64. [Download the latest report](https://github.com/homelab-0/open-approval/releases/latest/download/acceptance.json) or [verify its signature and repeat the tests](docs/releases.md#verify-a-signed-report), including [SPIRE workload identity](docs/dedicated-proof.md), shared sessions and Helm rollback.

<a id="development"></a>

## Contributing

[Open an issue](https://github.com/homelab-0/open-approval/issues) to describe a use case or report a bug. Use synthetic data for reproduction steps. Pull requests with a regression test make fixes easier to review.

Use the Go version in [`go.mod`](go.mod) and a running Docker daemon for the PostgreSQL test containers. The end-to-end suite requires Docker Engine 26+ and Docker Compose v2+.

Stop the demo to free its ports, then run both suites from the repository root. Run only one end-to-end suite per Docker daemon at a time. Each run removes the previous run’s containers and volumes.

```sh
go test -race ./...
go test -race -tags e2e -count=1 \
  -timeout 20m ./e2e/
```

Run `go generate ./...` after changing the OpenAPI contract or SQL queries. See the [acceptance tests](docs/acceptance.md) and [architecture decisions](docs/adr/) for background.

### Build a local image and Helm chart

With Docker Buildx and Helm installed, run [`scripts/build-local.sh`](scripts/build-local.sh). It loads the development image into Docker and writes a matching unsigned chart package to `dist/`. Nothing is published.

## License

Open Approval is licensed under the [Apache License 2.0](LICENSE).
