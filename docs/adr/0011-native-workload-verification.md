# Verify Workload Identity directly at the MCP Gate

A proxy that translates a workload certificate into a bearer token leaves the Gate unable to distinguish the original workload from another holder of that token. The [workload identity decision](https://github.com/homelab-0/open-approval/issues/85#issuecomment-8164362883) places verification in the MCP Gate, with SPIFFE and SPIRE as the first provider. The [protected listeners](../workload-identity.md) implement mutual TLS. [Dedicated automation](../protected-operations.md) requires v2 enforcement of the [configured Trust Level](https://github.com/homelab-0/open-approval/issues/84#issuecomment-8164176463). Personal and shared paths remain disabled.

## Consequences

- Extend [ADR-0005](0005-integrate-through-our-own-mcp-gate.md). Terminate mutual TLS at the Gate and verify both peers using X.509-SVIDs and trust bundles from the Workload API. On protected routes, workload authentication replaces the Runtime bearer token. Keep the Gate's Integration authentication and downstream credentials separate.
- Extend [ADR-0007](0007-runtime-registration.md). Only a Policy administrator may bind an exact SPIFFE ID, including its trust domain, to a dedicated Runtime. Reject unregistered or ambiguous identities. Keep the logical Runtime stable across equivalent replicas and routine renewals. Require a distinct identity for a new security boundary.
- A terminating intermediary authenticates itself. Forwarded identity headers alone cannot identify the originating Runtime. A shared Tool Gateway needs independent origin evidence, and interactive use also requires Delegation.
- In the reference Kubernetes installation, restrict issuance to attested nodes in the intended cluster, namespace, dedicated ServiceAccount and approved requesting container image digest. Protect workload creation, modification, admission and SPIRE registration.
- Isolate compatibility routes. Prevent bypass through legacy listeners, direct provider access or built-in actions. Keep an incorrectly configured endpoint unready. Refuse calls if required evidence expires, becomes unverifiable or loses its binding, including on reused connections. During an outage, continue only while the required evidence remains valid, fresh and verifiable.

The [protected Integration API](https://github.com/homelab-0/open-approval/issues/89#issuecomment-8169895678) defines how the service checks a binding during renewal, Authorization, retries and upgrades.

## May a sidecar hold a dedicated Runtime’s identity?

**Yes, for one explicitly approved pod boundary only.** The MCP Gate authenticates the sidecar as its immediate peer. Register the dedicated Runtime as the whole pod. The SVID proves which approved pod workload made the connection. It cannot identify a particular process, conversation or Person. A separately attested native client remains the reference path.

Require all of the following before admitting a sidecar deployment.

- One agent and its identity proxy per pod. No other application, tenant, independent agent or shared Tool Gateway may use this identity. The same rule applies to every equivalent replica.
- A dedicated ServiceAccount and exact SPIFFE ID. Match the attested cluster, node, namespace, ServiceAccount, requesting proxy container and approved digest. Pin every image by digest, including init containers. Enforce the approved pod composition, both images and startup configuration through admission controls and RBAC. Block unauthorized execution, injection, debug containers, mutation and ServiceAccount reuse.
- Mount the Workload API only into the proxy. Keep its private key and reusable evidence inside that boundary. Accept local requests only over a private Unix socket or pod loopback with host networking disabled. Expose no inbound proxy Service, host port or external listener. Allow only the intended Gate and verify its exact identity.
- Register this trust boundary explicitly. Distinguish pod-level assurance from a process identity in operator guidance and evidence. Keep administrative authorization, Delegation, session checks and per-action Decisions intact. If the constraints cannot be enforced or verified, keep that path disabled.

This does not authorize a shared gateway to claim an originating identity. The Gate and service still terminate their own mutual TLS. A sidecar test cannot replace the dedicated native proof or the two-person shared-gateway proof. The chart never injects a sidecar. Operators must explicitly configure protected routes.
