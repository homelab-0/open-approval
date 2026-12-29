# Confirm a Runtime through a shared Open Connector

Use this opt-in development path when several interactive Runtimes use one Tool Gateway. The gateway can discover tools and forward input. Only the independently authenticated originating Runtime can obtain an approval link or a tool result. A gateway connection, an agent name or a reference alone cannot select a Person.

## Run the proof

Use the [dedicated proof prerequisites](dedicated-proof.md). Start from a clean checkout with Docker running. These commands build a local image and chart and run three separate kind clusters. The dedicated proof checks SPIRE 1.16.1 and 1.17.0. The shared proof uses 1.16.1. All three use hardened SPIRE chart 0.31.2.

```sh
set -e
scripts/build-local.sh
OA_DEDICATED_REPORT="$PWD/dist/dedicated.txt" e2e/kubernetes/verify local dedicated
OA_SHARED_REPORT="$PWD/dist/shared.txt" e2e/kubernetes/verify local shared
```

The [shared fixture](../e2e/kubernetes/shared.py) uses a single digest-pinned, unmodified Open Connector, a separate outbound sidecar, two Runtime Pods, a Session Authority, Dex, PostgreSQL and a synthetic CRM. The trusted test backend exchanges OIDC codes and stores separate server-side logins. It controls the fixture over private Kubernetes port forwards. The [fixture program](../e2e/sharedprobe/main.go) is for disposable tests only.

The overlap test adds a second Gate and service pair using the same attested images and roles. Separate Services pin each challenge and its confirmation to the same Gate. The test checks the actual endpoints and races two independently confirmed Attempts for one operation, with a duplicate of each. This arrangement models a rolling update. It does not enable general load balancing of in-flight challenges.

Sam proposes the assignments. Alice and Bob each accept their own scope. Sam then reviews three identical reads across two Alice chat logins and one Bob login. The [test](../e2e/kubernetes/shared_test.go) measures committed database changes, Audit Trail records and calls counted by the provider.

| Step | New requests | Grants consumed | Provider calls |
| --- | ---: | ---: | ---: |
| Discovery, issuing a challenge, waiting or reviewing | 0 | 0 | 0 |
| First confirmed request in each session | 1 | 0 | 0 |
| Each refusal or replay | 0 | 0 | 0 |
| Four confirmations racing for one approved call | 0 | 1 | 1 |
| All three sessions combined | 3 | 3 | 3 |

The test changes connection credentials, gateway identities, routes, references, both route and reference together, challenges, login evidence and arguments with no request, a pending request and an active Grant. It also tests expiry, an unavailable Session Authority and a login ending after challenge issuance. The other sessions must still work. A local result is unsigned. See [release verification](releases.md#kubernetes-verifier-interface) for candidate and public runs.

## Register the route

Start with the [interactive Policy and Session Authority](interactive-sessions.md#pin-the-two-identities). Include these two fields inside `runtimes.tools.report.workload` when registering the assignment.

```yaml
gateway_spiffe_id: spiffe://example.org/ns/tools/sa/connector
gateway_route: reports
```

Keep `spiffe_id` for the originating Runtime and `route` for the provider connection. Give each independently authorized Runtime a distinct SPIFFE ID and a unique gateway route. Changing an assignment requires higher revisions and fresh consent. Once recorded as shared, a Runtime cannot drop the gateway requirement. Apply the database migrations through `00020` before loading the Policy.

After consent, configure the [protected Gate](protected-operations.md#configure-the-dedicated-gate) with the same provider and this matching binding. Replace the synthetic Delegation ID with the active one from **Agents**.

```yaml
bindings:
  report:
    spiffe_id: spiffe://example.org/ns/agents/sa/report
    binding_id: reports
    assignment_revision: 1
    route: crm
    gateway_spiffe_id: spiffe://example.org/ns/tools/sa/connector
    gateway_route: reports
    delegation_id: 99a71402-f806-4c83-ac3e-b667eccd9425
```

List both workloads under `workload.clients` with exact ServiceAccounts and matching Pod selectors. Configure `workload.sessionAuthority` separately for the service. Preflight checks every configured route and tool. An invalid assignment can make the Gate unready until its configuration is corrected. Keep the compatibility path separate. Restrict provider access and credentials to the protected Gate.

## Connect the gateway

Run [shared.NewForwarder](../shared/forwarder.go) as a dedicated outbound sidecar. Pin the Gate HTTPS origin and exact SPIFFE ID. Mount the SPIFFE Workload API only in the sidecar. Never give this Pod a Runtime identity. Limit egress to necessary dependencies, DNS and the Gate. Restrict who can modify the Pod or its registrations.

The [pinned Connector](https://github.com/oomol-lab/open-connector/blob/2427a2bbaef6a1bb9d283dd15c9ae5278934c381/docs/custom-mcp.md) supports private network endpoints and disallows loopback. In the isolated fixture the sidecar binds to its Pod IP, exposes no Kubernetes Service on that port, denies external ingress and checks the local and remote socket addresses. Register the streamable HTTP endpoint `http://<pod-ip>:8090/shared/reports/mcp` for the lifetime of that Pod. Recreate the endpoint and credentials when replacing the Pod. Never send credentials to a stale address.

Give each connection a different random bearer credential. Supply the sidecar with a map from route names to hexadecimal SHA-256 hashes of these high-entropy values. The sidecar verifies the selected route, drops incoming headers and forwards only to that path over mutual TLS. Scope each Connector token to its own action and connection. The stock image needs no modification.

## Integrate the trusted client

1. Keep the authenticated [chat login](interactive-sessions.md) on the server. Construct a `sessionauthority.Intent` from trusted assignment data before selecting credentials. Include the originating Runtime, Gate, service audience, gateway and gateway route, Delegation, exact Invocation and effective Permission. Use `authorizations` and a fresh canonical UUID key for a new operation.
2. Call [shared.Prepare](../shared/client.go) with that login, intent and original JSON arguments. Save `Pending.Attempt()` in the authoritative store before forwarding `Pending.Arguments()`. Keep the Pending object in the original request context. Exclude the reserved `oa_ref` field from model input. The library rejects supplied values, adds an opaque reference and computes the exact digest without it.
3. Send the augmented arguments through Open Connector. The Gate removes the reference before computing the provider digest or dispatching. It returns one opaque challenge as MCP text. Never use a returned reference, route or challenge to choose a Pending object, user or destination.
4. Use `shared.NewClient` with the originating Runtime's Workload API and pinned Gate. Call `Pending.Confirm` on the original object. This sends the challenge and original binding directly to `POST /v1/confirm` over mutual TLS. The Gate and service check both workload identities, the [v2 evidence](../api/protected-v2.md#interactive-calls-through-a-shared-gateway) and the current chat session. Deliver the reply only to that same session.

Challenges expire within 30 seconds and are single-use. Use one Gate replica for this path. Restart, capacity exhaustion or a different replica can invalidate a challenge. A retry needs a fresh Attempt and challenge with the same operation key. After human approval, use a new operation key for the intended execution. An unavailable response can mean the action already ran. Never automatically switch keys to retry an uncertain dispatch. Durable admission and dispatch checks prevent duplicate execution. They cannot recover lost provider response bytes.

The trusted backend, Session Authority, originating software, Gate, SPIRE administrators and cluster operator remain trusted. The gateway sees tool input. Do not send sign-in tokens, session proofs or provider credentials through it. Keep references, challenges and login evidence out of logs.
