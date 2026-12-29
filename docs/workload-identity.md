# Verify an MCP Gate and a dedicated workload with SPIFFE

The optional protected listeners support **transport verification only**. A dedicated workload authenticates the MCP Gate and the Gate authenticates the workload. On a second connection, the Gate and the Open Approval service authenticate each other.

A successful health check proves the peers can establish mutual TLS. It does not bind a Runtime to a Person, accept Delegation or permit a tool call. The [protected Integration API](https://github.com/homelab-0/open-approval/issues/92) must enforce those checks before protected operations become available. The listeners are off by default. Keep existing credential routes separate.

## Prepare the three identities

Use a separate SPIFFE ID for each role. Equivalent replicas of one role may share its identity. The examples use a synthetic trust domain.

| Process | Local SPIFFE ID | Exact peer it expects |
| --- | --- | --- |
| Dedicated client | `spiffe://example.org/agents/research` | Gate |
| MCP Gate | `spiffe://example.org/approval/gate` | Dedicated client inbound, service outbound |
| Service | `spiffe://example.org/approval/service` | Gate |

Give each process access to its own [SPIFFE Workload API](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/workloadapi) through a local Unix socket. Each process must receive one X.509-SVID matching its configured ID. Duplicate, wildcard and prefix registrations are unsuitable. `OA_SPIFFE_PEERS` accepts a comma-separated list of distinct, complete incoming peer IDs. This list controls the transport only. It grants no ability to register a Runtime or represent a Person.

For Kubernetes, use the [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi) to mount the socket in the requesting container. Limit issuance to attested nodes in the intended cluster. Match the exact namespace, dedicated ServiceAccount, container name and immutable [container image digest](https://github.com/spiffe/spire/blob/main/doc/plugin_agent_workloadattestor_k8s.md). Constrain workload creation, mutation, execution and registration permissions. Verify the selectors emitted on each supported platform. Check that a different container or image cannot obtain the identity. A pod label alone is insufficient.

Use direct internal connections or TLS passthrough. A terminating proxy becomes the authenticated peer. Keep the operator port private and prevent the workload from connecting directly to providers or the service. Do not expose the same privileged target through a compatibility route.

## Configure the listeners

Use a build from this checkout for an isolated test. The released credential chart does not configure these listeners.

Add these variables to the normal `open-approval serve` environment. The protected listener is separate from the v1 Integration API.

```sh
OA_WORKLOAD_ADDR=:8444
SPIFFE_ENDPOINT_SOCKET=unix:///spiffe-workload-api/spire-agent.sock
OA_SPIFFE_ID=spiffe://example.org/approval/service
OA_SPIFFE_PEERS=spiffe://example.org/approval/gate
```

Run a separate `open-approval gate` process with the following settings. Set the HTTPS origin to the protected service port. The Gate checks the service SPIFFE ID, opens a fresh TLS connection for each probe and follows no redirects.

```sh
OA_WORKLOAD_ADDR=:8443
SPIFFE_ENDPOINT_SOCKET=unix:///spiffe-workload-api/spire-agent.sock
OA_SPIFFE_ID=spiffe://example.org/approval/gate
OA_SPIFFE_PEERS=spiffe://example.org/agents/research
OA_WORKLOAD_SERVICE_URL=https://approval-api.example.org:8444
OA_SPIFFE_SERVICE_ID=spiffe://example.org/approval/service
```

Leave `OA_GATE_CONFIG` and `OA_GATE_ADDR` unset on this process. It never loads the credential configuration, opens a plaintext Gate port, or contacts a provider. Missing or conflicting settings fail startup. A socket injected by the platform alone does not select protected mode.

The dedicated client must present its own X.509-SVID and verify the Gate's exact ID against its current bundles. Use the [SPIFFE mutual TLS client](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig#MTLSClientConfig) with an exact ID authorizer. Omit bearer tokens, cookies, proxy identity headers and trailers.

## Interpret health and readiness

| Listener | Request | Expected result |
| --- | --- | --- |
| Private metrics | `GET /healthz` | 200 while the process serves |
| Private metrics | `GET /readyz/identity` | 200 with usable local identity and peer bundles. On the Gate this also requires a successful service handshake and probe. Otherwise 503. |
| Private metrics | `GET /readyz/workload` | 503 while protected operations are unavailable |
| Private metrics | `GET /readyz` | 503 on a protected Gate. The service retains its existing database and Policy checks. |
| Protected TLS | `GET /healthz` | 204 for an authenticated peer with a healthy transport path |
| Protected TLS | MCP and Integration operations | 503 even for a valid peer. No approval or dispatch. |

Unknown peers and clients without certificates cannot complete mutual TLS. Conflicting credentials or forwarded identity headers on a valid connection return 403. Each incoming request rechecks the two certificates used for its handshake against the current trust bundles. TLS session resumption is disabled.

The adapter watches the Workload API and reopens a quiet stream after 150 seconds to obtain a fresh snapshot. A transport interruption can use the last valid snapshot for up to five minutes **from receipt**, bounded by certificate validity. Invalid identity updates and trust withdrawal take effect on observation. A renewed certificate for the same ID can establish a new connection. It cannot extend the expired certificate on an existing connection.

## Repeat the checks

The regular tests use a synthetic streaming Workload API on Unix sockets, real TLS and a disposable PostgreSQL database. Run them with Docker available.

```sh
go test -race ./internal/workload ./internal/app
```

For the real SPIRE check, use a disposable Linux environment with Docker and the verified `spire-server` and `spire-agent` binaries from [SPIRE 1.17.0](https://github.com/spiffe/spire/releases/tag/v1.17.0) on PATH. Look for a passing `TestSPIRELocal`.

```sh
go test -tags spiretest -race -count=1 -run '^TestSPIRELocal$' -v ./internal/app
```

This check starts a loopback SPIRE server and three temporary agents. It uses Unix user selectors and separate sockets for the synthetic roles. It requires successful mutual TLS across both hops, a rejected bearer credential and a closed MCP path. It does not establish Kubernetes attestation, process isolation or [release acceptance](https://github.com/homelab-0/open-approval/issues/88#issuecomment-8170123948).
