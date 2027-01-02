# Protected Integration API v2

Only the authenticated MCP Gate uses this API, on the dedicated service listener. Each hop terminates mutual TLS. The service verifies the Gate independently and resolves its one registered Integration and Tenant. The Gate is trusted to observe the original peer and hash the provider call accurately. The service never accepts a caller-selected Tenant, Integration or Person.

Use POST with a single JSON object, no query string, credentials, proxy headers or trailers. The maximum body size is 1 MiB. [The typed protocol](../internal/protected/protocol.go) defines the wire fields. Unknown or duplicate fields, arrays, nulls and unrecognized evidence fail closed. [v1](openapi.yaml) stays on the separate compatibility listener.

The [reviewed contract](#reviewed-operations) remains the default. The [enrolled contract](#enrolled-operations) adds explicit support for Policy authority and a single-use dispatch claim. Both use the same protected listener and peer checks.

## Reviewed operations

| Endpoint | Required input | Success |
| --- | --- | --- |
| `/v2/ready` | A Route for one configured tool | 204 if current registration and Policy permit that route. This check grants no authority. |
| `/v2/approval-requests` | Call | Open or find a request, without spending a Grant. |
| `/v2/status` | Call with `request_id` and optional `wait_seconds` from 0 to 50 | Observe the current state. Each poll checks authority in a new transaction. |
| `/v2/cancel` | Call with `request_id` | Cancel a pending request for this exact invocation and assignment. |
| `/v2/authorizations` | Call | Return the request if review is needed, or authorize under a covering Grant. Consumes a one-time Grant exactly once. |
| `/v2/dispatch` | Call with the Authorization's original key and `authorization_id` | Only the first successful claim permits one provider send. |
| `/v2/result` | Call with the same key and `authorization_id` | Recheck access after dispatch, before releasing buffered output to the verified caller. No provider output is stored here. |
| `/v2/outcomes` | Only `authorization_id` and `outcome` | 204 for a write report from the original authenticated Gate. Accept `executed`, `not-executed` or `unknown`. A later definitive report can settle an unknown Outcome after retirement. |

Successful Call responses use HTTP 200 and contain either `request_id`, `state` and `url`, or `authorization_id` and an optional `outcome_due_by` for writes. A 403 refusal, 409 operation conflict or 503 unavailability conveys no permission or request link. Never dispatch on a timeout, an error, a status response or a recovered Authorization alone.

## Enrolled operations

**Available in v0.4.0.** The service leaves this contract off by default. [Prepare the service and enroll each Runtime](../docs/upgrade-recovery.md#activate-policy-dispatch). A Gate binding with `authorization_contract: policy-dispatch-v1` requires an enrolled Runtime. Every operation carries `capability: policy-dispatch-v1`. A missing or unknown capability cannot grant access to enrolled work. Never switch to the reviewed or bearer API on failure.

Use the [enrolled request types](../internal/protected/operation.go) with the existing Call evidence. A nonzero canonical UUID identifies one logical delivery across Gate replicas. The service selects the authority. An operation key already used under the previous contract remains reserved.

| Endpoint | Enrolled behavior |
| --- | --- |
| `/v2/attempts` | Submit the configured Route and capability. Check the echoed capability, route hash and positive Runtime generation. Capture that generation before issuing a shared challenge. This check grants no permission. |
| `/v2/authorizations` | Send a Call with the captured `generation`. HTTP 202 returns a review. HTTP 200 returns an Authorization ID, key, digest, effective Permission, Policy version, dispatch deadline and exactly one source. Verify a Grant ID for `grant` or a nonempty list of rule IDs for `policy`. |
| `/v2/status` | Observe a review with the original key, generation and request ID. The shared gateway cannot make status calls. An approved review still requires a fresh delivery of the intended Invocation. |
| `/v2/dispatch` | Present the authorized Call, generation, Authorization ID and a fresh Gate-generated `claimant_id`. Check the returned IDs and deadline before one provider send. A write acknowledgement starts the reporting clock. |
| `/v2/outcomes` | The original Gate reports the Authorization ID, claimant ID, capability and Outcome. The same evidence can be reported again after a lost acknowledgement or Runtime retirement. |
| `/v2/result` | Present the same claim. Check access again before returning any buffered response to the original caller. No provider output goes to the service. |

The [reply schemas](credential-v2.yaml) for Authorization, Review, Dispatch and Release are shared across transports. Protected requests always use SPIFFE evidence. The Gate rejects provider approval fields and strips `oa_ref` from shared calls. Every personal direct action needs current, scoped consent in addition to its Delegation.

A dedicated Gate takes a fresh workload observation for each operation. A shared Gate reuses the exact confirmed evidence for admission, dispatch and result checks. The service checks the Originating Session independently at each step. A pause invalidates outstanding challenges even after resume. An independent enrolled route can keep serving its user.

Recover a lost Authorization reply with the same key and fresh proof. Shared recovery requires a new challenge and confirmation. A lost dispatch reply never permits another send. If execution is uncertain or result access is lost, `result_unavailable` directs the caller to check the provider. An unsettled identical change remains blocked under a new key.

## Call and evidence

- `key` identifies a logical operation within an Integration. Use 1–255 bytes and never recycle it. A status or cancellation operation has its own key. The MCP Gate uses the canonical UUID of a tool call as its Authorization key.
- `invocation` includes `runtime_id`, `connection`, `account`, `action`, optional `resource`, declared `permission` and `digest`. The digest is the lower-case SHA-256 of the [canonical tool call](../internal/gate/invocation.go). Only the digest crosses the service boundary. The service applies Permission floors and checks the configured Scope and rules.
- `evidence` includes a fresh UUID `attempt_id`, exact SPIFFE `origin`, `binding_id`, positive `assignment_revision`, observed `route`, exact service SPIFFE ID as `audience`, RFC 3339 `verified_at` and `expires_at`, and a separate `digest`. This digest covers the complete typed Invocation using SHA-256 of its Go JSON encoding in [declaration order](../internal/protected/protocol.go). The Gate caps evidence at 30 seconds and the observed peer deadline. The service rejects future, expired or longer-than-five-minute observations.
- Route checks carry `runtime_id`, `origin`, `binding_id`, `assignment_revision`, `connection`, `account`, `action` and `permission`. They cannot be exchanged for a request or Authorization.

Idempotency binds the operation, target, stable assignment, Invocation and effective Permission. A new presentation of the same operation may use fresh proof. Reusing an Attempt for a different presentation is refused. PostgreSQL coordinates operation keys, Grant consumption and dispatch ownership across replicas. Operation hashes and identifiers remain reserved after history pruning to prevent an old delivery from acquiring new authority. No reusable credentials, certificates, raw provider inputs or results are stored in those records.

## Standing Delegation

For a dedicated personal Runtime, set `delegation_id` in both the Route and the Call's `evidence` to the canonical UUID of the active Standing Delegation. The Gate reads it from the operator's binding. Omit it for automation. A reference alone authorizes nothing. The service resolves the enrolled Person from the current assignment, then matches Tenant, Integration, Runtime, binding, revision, active consent, review deadline, allowed action and effective Permission. The workload, connection, account and resource must still match registration.

Consent is part of operation identity. A new Delegation requires new keys and fresh approvals. Losing consent also blocks observation, cancellation, recovery, dispatch and release of protected results. The original Gate can still submit an Outcome. An inbox sign-out has no effect on Standing Delegation.

## Interactive Delegation

An interactive binding requires the active `delegation_id`, a `session_id` UUID and the `attempt_id` UUID issued by the authenticated chat backend in `evidence`. Other modes refuse session evidence. The backend creates an Attempt before routing and binds it to the intended operation, including its target request or Authorization. For a direct v2 integration, a dispatch or result check gets its own Attempt and uses the original Authorization key. Retry the same logical operation with fresh evidence in the same session. The session forms part of stable authority. Attempt IDs and certificate serial numbers do not.

For every observation the service sends a fresh nonce, the session ID and the Attempt ID directly to `POST /v1/session-checks` on the configured Session Authority over mutual TLS. Session-only checks during review and expiry reconciliation omit the Attempt ID. The authority independently returns the verified identity, status and, for a call, the stored intent digest. The service matches the digest against its own reconstruction. The [wire types](../internal/protected/session.go) and [Go helper](../sessionauthority/authority.go) define the contract. Keep raw sign-in tokens, chat cookies and identity claims out of v2.

See [interactive sessions](../docs/interactive-sessions.md) and the [accepted decision](https://github.com/homelab-0/open-approval/issues/89#issuecomment-8169895678). The dedicated Gate refuses interactive route preflight.

### Interactive calls through a shared gateway

The [shared MCP route](../docs/shared-gateway.md) requires `gateway` and `gateway_route` on the v2 Route and in Call evidence. These match the registered gateway SPIFFE ID and unique route. Evidence also carries the `reference` UUID and `confirmation` digest of the challenge. Omission, substitution or adding these fields to another mode fails closed.

The service validates the Session Authority Attempt for `authorizations`, including both gateway fields and the reference. This one confirmation covers one synchronous execution. The Gate must reuse its exact evidence, attempt and operation key for `dispatch` and `result` and include the returned Authorization ID. Each step rechecks the current session and assignment. The evidence window is at most 30 seconds. The service records admission once across replicas and durably claims dispatch before provider contact. A later retry needs a new Attempt and confirmation, even with the same key. A committed dispatch cannot be repeated. Shared evidence is ineligible for other v2 operations.
