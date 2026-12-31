# Verify an MCP Gate and a dedicated workload with SPIFFE

Start with **transport verification**. A dedicated workload authenticates the MCP Gate and the Gate authenticates the workload. On a second connection, the Gate and the Open Approval service authenticate each other.

A successful health check proves the peers can establish mutual TLS. It does not bind a Runtime to a Person, accept Delegation or permit a tool call. To test a dedicated automation or personal Runtime, follow the [protected operations guide](protected-operations.md) after verifying both hops. The listeners are off by default. Keep existing credential routes separate.

## Prepare the three identities

Use a separate SPIFFE ID for each role. Equivalent replicas of one role may share its identity. The examples use a synthetic trust domain.

| Process | Local SPIFFE ID | Exact peer it expects |
| --- | --- | --- |
| Dedicated client | `spiffe://example.org/ns/agents/sa/research` | Gate |
| MCP Gate | `spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate` | Dedicated client inbound, service outbound |
| Service | `spiffe://example.org/ns/approvals/sa/oa-approval-service` | Gate |

Give each process access to its own [SPIFFE Workload API](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/workloadapi) through a local Unix socket. Each process must receive one X.509-SVID matching its configured ID. Duplicate, wildcard and prefix registrations are unsuitable. `OA_SPIFFE_PEERS` accepts a comma-separated list of distinct, complete incoming peer IDs. This list controls the transport only. It grants no ability to register a Runtime or represent a Person.

For Kubernetes, use the [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi) to mount the socket in the requesting container. Limit issuance to attested nodes in the intended cluster. Match the exact namespace, dedicated ServiceAccount, container name and immutable [container image digest](https://github.com/spiffe/spire/blob/main/doc/plugin_agent_workloadattestor_k8s.md). Constrain workload creation, mutation, execution and registration permissions. Verify the selectors emitted on each supported platform. Check that a different container or image cannot obtain the identity. A pod label alone is insufficient.

Use direct internal connections or TLS passthrough. A terminating proxy becomes the authenticated peer. Keep the operator port private and prevent the workload from connecting directly to providers or the service. Do not expose the same privileged target through a compatibility route.

For a client without native SPIFFE support, [ADR-0011](adr/0011-native-workload-verification.md) permits a tightly constrained sidecar for a single dedicated workload. Record the pod as the identity boundary. This exception never covers shared gateways. The [outbound sidecar for Open Connector](shared-gateway.md#connect-the-gateway) establishes only the gateway identity. Each originating Runtime must still authenticate independently.

Configure a dedicated sidecar to negotiate TLS 1.3 upstream and send only the [accepted transport headers](../internal/workload/verify.go). For Envoy, explicitly allow `TLSv1_3` in `tls_maximum_protocol_version`. The client defaults differ between [Envoy 1.33](https://www.envoyproxy.io/docs/envoy/v1.33.0/api-v3/extensions/transport_sockets/tls/v3/common.proto) and [newer builds](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto). Remove generated forwarding and proxy headers such as `X-Forwarded-Proto` and `X-Envoy-*` on this hop. Verify the actual outgoing request against the Gate. Retry the authenticated health check with bounded backoff while waiting for initial identity issuance.

## Configure the listeners

Use the [Helm chart from this checkout](../charts/open-approval/README.md#test-protected-listeners) for an isolated test. It derives the service and Gate settings below from the namespace, release name, trust domain and dedicated clients. The `approval` release in `approvals` uses container names `open-approval` and `protected-gate`. The separate compatibility Gate must receive neither a socket nor an identity.

The chart does not provision SPIRE. Check the image selector reported by the workload attestor before registering each container. The disposable proof uses `k8s:container-image:<repository>@sha256:<digest>` with no tag. An image index, its platform manifest and a local archive import may have different digests. Preserve verified artifact provenance when resolving these references. If the digest differs, correct the import or registration before retrying. Keep the digest selector in place.

### Direct process settings

Add these variables to the normal `open-approval serve` environment. The protected listener is separate from the v1 Integration API.

```sh
OA_WORKLOAD_ADDR=:8444
SPIFFE_ENDPOINT_SOCKET=unix:///spiffe-workload-api/spire-agent.sock
OA_SPIFFE_ID=spiffe://example.org/ns/approvals/sa/oa-approval-service
OA_SPIFFE_PEERS=spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate
```

Run a separate `open-approval gate` process with the following settings. Set the HTTPS origin to the protected service port. The Gate checks the service SPIFFE ID, opens a fresh TLS connection for each probe and follows no redirects.

```sh
OA_WORKLOAD_ADDR=:8443
SPIFFE_ENDPOINT_SOCKET=unix:///spiffe-workload-api/spire-agent.sock
OA_SPIFFE_ID=spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate
OA_SPIFFE_PEERS=spiffe://example.org/ns/agents/sa/research
OA_WORKLOAD_SERVICE_URL=https://oa-approval-protected-api:8444
OA_SPIFFE_SERVICE_ID=spiffe://example.org/ns/approvals/sa/oa-approval-service
```

Leave `OA_GATE_CONFIG` and `OA_GATE_ADDR` unset on this process. The Gate never loads the v1 configuration or opens a plaintext port. Leave `OA_PROTECTED_GATE_CONFIG` unset for transport checks. In this mode it never contacts a provider. Missing or conflicting settings fail startup. A socket injected by the platform alone does not select protected mode.

The dedicated client must present its own X.509-SVID and verify the Gate's exact ID against its current bundles. Use the [SPIFFE mutual TLS client](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig#MTLSClientConfig) with an exact ID authorizer. Omit bearer tokens, cookies, proxy identity headers and trailers.

## Interpret health and readiness

| Listener | Request | Expected result |
| --- | --- | --- |
| Private metrics | `GET /healthz` | 200 while the process serves |
| Private metrics | `GET /readyz/identity` | 200 with usable local identity and peer bundles. On the Gate this also requires a successful service handshake and probe. Otherwise 503. |
| Private metrics | `GET /readyz/workload` | 503 in transport-only mode. The v2 service needs an enabled automation binding or current personal consent. The Gate checks every configured tool against registration, Policy and applicable consent. |
| Private metrics | `GET /readyz` | The protected Gate reports workload readiness. The service retains its database and Policy checks. |
| Protected TLS | `GET /healthz` | 204 for an authenticated peer with a healthy transport path |
| Protected TLS | MCP and Integration operations | 503 in transport-only mode. Explicitly configured routes enforce [v2](../api/protected-v2.md). |

Unknown peers and clients without certificates cannot complete mutual TLS. Conflicting credentials or forwarded identity headers on a valid connection return 403. Each incoming request rechecks the two certificates used for its handshake against the current trust bundles. TLS session resumption is disabled.

The adapter watches the Workload API and reopens a quiet stream after 150 seconds to obtain a fresh snapshot. A transport interruption can use the last valid snapshot for up to five minutes **from receipt**, bounded by certificate validity. Invalid identity updates and trust withdrawal take effect on observation. A renewed certificate for the same ID can establish a new connection. It cannot extend the expired certificate on an existing connection.

For pooled HTTP/1.1 clients, a request in the last ten seconds of either certificate chain's lifetime signals `Connection: close`. The next call opens a new authenticated connection. If a connection is idle across expiry, the first expired request receives 403 and the connection closes. Renew both endpoints independently. Never replay an operation automatically on a refusal. A temporary loss of trust also blocks requests, but the connection can recover if trust returns while the original certificates are still valid.

## Diagnose protected service calls

Look for `protected service call failed` in the Gate log. The `route` field identifies the step (`healthz`, `ready`, `authorizations`, `dispatch`, `outcomes` or `result`). The `reason` field distinguishes DNS lookup (`lookup`), TCP connection (`connect`), TLS handshake (`tls`), identity checks (`identity`) and timeouts (`timeout`). A service response with an unexpected HTTP status includes the numeric `status`. The Gate omits raw errors, identities, credentials and payloads from these diagnostics.

The Gate opens a fresh authenticated connection for each service call. On a DNS or TCP dial timeout, it can try once more with an independent resolver before sending any HTTP request. Identity probes still have two seconds and v2 calls five seconds per step. The service uses the same dial behavior when opening a connection to the Session Authority. Its two-second deadline and connection pooling are unchanged.

For pod-wide resolver settings, see [Configure pod DNS](../charts/open-approval/README.md#configure-pod-dns). If the tool may already have run, follow the [result recovery guidance](protected-operations.md#follow-one-request).

## Repeat the checks

The regular tests use a synthetic streaming Workload API on Unix sockets, real TLS and a disposable PostgreSQL database. Run them with Docker available.

```sh
go test -race ./internal/workload ./internal/app
```

On Linux amd64 with Docker, reproduce the two CI runs with `scripts/check-spire.sh 1.16.1` and `scripts/check-spire.sh 1.17.0`. Each run verifies the upstream archive against its pinned SHA-256 digest before extracting and running the test.

To use existing installations instead, use a disposable Linux environment with Docker and the verified `spire-server` and `spire-agent` binaries from [SPIRE 1.16.1](https://github.com/spiffe/spire/releases/tag/v1.16.1) or [1.17.0](https://github.com/spiffe/spire/releases/tag/v1.17.0) on PATH. Repeat the command separately for each version with a matching server and agent. The [hardened SPIRE chart 0.31.2](https://github.com/spiffe/helm-charts-hardened/releases/tag/spire-0.31.2) uses 1.16.1. Look for a passing `TestSPIRELocal`.

```sh
go test -tags spiretest -race -count=1 -run '^TestSPIRELocal$' -v ./internal/app
```

This check starts a loopback SPIRE server and three temporary agents. It uses Unix user selectors and separate sockets for the synthetic roles. It checks mutual TLS across both hops, rejection of bearer credentials and a closed MCP path in transport-only mode. It then exercises both dedicated automation and personal pairing. Each case requires a separate inbox Decision and checks that duplicate deliveries across two Gates reach the synthetic provider only once. The personal case also verifies that revoking consent removes readiness. It does not establish Kubernetes attestation, process isolation or [release acceptance](https://github.com/homelab-0/open-approval/issues/88#issuecomment-8170123948).
