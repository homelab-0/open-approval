# Run a dedicated Runtime through the protected MCP Gate

The protected MCP Gate supports one dedicated workload per Runtime and one fixed provider connection per binding. By default, a named Reviewer approves the action. **Automation represents nobody.** A personal Runtime requires administrative authorization and the enrolled Person’s [Standing Delegation](https://github.com/homelab-0/open-approval/issues/86#issuecomment-8164782732). The [interactive service API](interactive-sessions.md) requires a separate Session Authority. To enable interactive access, configure a [separate shared route](shared-gateway.md) with independent confirmation.

Use a disposable environment and synthetic data. The [Kubernetes acceptance proof](dedicated-proof.md) and signed release checks are separate.

## Before activation

1. Use separate migration and service logins. The service needs a non-owner role subject to [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html). Apply migrations through 00028 and upgrade the service replicas and Gates. Protected rows require a service binary that declares support for both v2 and consent. Keep credential traffic on separate Integrations.
2. Verify [both SPIFFE connections](workload-identity.md) and the real image and ServiceAccount selectors. Keep the provider credential only on the protected Gate. Restrict provider access to that Gate. Block equivalent paths through credential Gates, alternate tools and direct provider access. Check additive network policies.
3. Drain older replicas and withdraw their access before activating protected Policy. Settle existing writes first. Keep the old Gate identity reachable for any outstanding protected Outcome reports.
4. Review the new Policy and take a database backup. **Loading a protected Integration permanently raises its minimum to v2 and workload trust.** Use a new Integration ID for an isolated trial. Merely enabling the SPIFFE listeners does not activate a route.

## Configure the service

The example uses the identities from the [transport guide](workload-identity.md#prepare-the-three-identities). The service resolves the exact authenticated Gate to one Integration and Tenant. It verifies the origin, assignment, connection, provider account, action, resource and effective Permission on each operation.

```yaml
tenant: lab
people:
  sam: {subject: sam-subject}
admins: [sam]
integrations:
  tools:
    gate_spiffe_id: spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate
runtime_revision: 1
runtimes:
  tools:
    report:
      type: automation
      workload:
        spiffe_id: spiffe://example.org/ns/agents/sa/research
        binding_id: reports
        assignment_revision: 1
        route: crm
        account: sample
        actions: [crm.lookup]
        ceiling: read
rules:
  - match: {integration: tools, runtime: report, connection: crm, action: crm.lookup}
    requirements: [[sam]]
    max_shape: exact
    allow_reusable: false
```

A protected Integration cannot have token hashes. Its Runtimes cannot have credential IDs. Actions are exact IDs. An omitted resource matches only an invocation without a resource. The built-in dedicated MCP path uses resource-less actions and includes the full arguments in the exact-call digest. The account is the operator's configured account identifier. Keep it synchronized with the account behind the downstream credential.

Increment `runtime_revision` for registration and authorization Policy changes, including rule, floor and group edits. Increment the affected Runtime's `assignment_revision` as well when changing its workload, binding, Person or scope. A replacement ends the old assignment, cancels its pending requests, revokes active Grants and invalidates previous Authorizations. A routine SVID renewal under the same identity requires neither change. Retired Runtime IDs cannot be reused. Reassigning to another Person or changing between personal and automation also requires a fresh SPIFFE ID and binding ID. Provision the replacement identity separately. Replaced IDs remain reserved.

## Pair a personal Runtime

For a first personal read, start with the service example above in a fresh Tenant. Make these changes **before** loading it. Enroll Alice under `people` with `alice: {subject: alice-subject}`, keep Sam as administrator and Reviewer, and replace `type: automation` under `report` with the following two fields. Keep the existing `workload` and exact-read rule.

```yaml
type: personal
person: alice
```

1. Sam signs in and opens **Agents**. Check the Integration, Runtime, registered SPIFFE ID, assignment revision, provider connection and account label. Select only `crm.lookup`, set the ceiling to `read`, choose the duration and click **Authorize and propose**.
2. Alice signs in independently. Under **Agents**, review the proposal and select **Accept delegation** or **Decline**. Only Alice can accept this proposal. If Alice is also the administrator, she still has to perform both steps. The displayed SPIFFE ID specifies the identity the Gate must verify on every call. The configured account label does not prove ownership of the provider account.
3. Copy the active Delegation ID into the Gate configuration below. Consent permits background requests even while Alice is signed out. It creates no Grant. Sam still decides on the exact call in the inbox.

These optional Tenant-level settings show the defaults. Set `separate_administrator: true` to require different people.

```yaml
delegation:
  standing_days: 30
  max_standing_days: 90
  review_days: 90
  separate_administrator: false
```

Durations are whole 24-hour days from acceptance. The default cannot exceed the maximum. Setting only a smaller maximum also reduces the default. The maximum and review interval must each be 1–90 days. Increasing a limit never extends existing consent. A proposal records administrative review. **Mark registration reviewed** updates the review deadline independently of consent. Overdue personal review ends the assignment's authority. Automation stays registered until disabled or retired and shows its next review date.

### Change or end consent

- An administrator can propose a renewal or a wider Scope. The existing Delegation stays in force until it ends or Alice accepts the replacement. Declining a renewal leaves existing consent unchanged. Acceptance replaces the ID and requires fresh action approvals.
- Alice or an administrator can narrow the action list or permission ceiling immediately. Open Approval cancels affected pending work, revokes affected Grants and withdraws any outstanding proposal. It keeps unrelated authority intact.
- Either can revoke personal consent or disable the Runtime. Only an administrator can re-enable it. Re-enabling requires new pairing. Emergency Disable uses a separate operator control. The Kill Switch leaves the Delegation intact.
- Expiry cancels affected pending requests and expires remaining Grants. Withdrawal, replacement, disablement, retirement and Identity Recovery revoke them. Neither old approvals nor successful Authorization retries regain authority. The original Gate can report late Outcomes.
- **Agents** lists only your assignments unless you administer the Tenant. Search by Runtime, Integration, person or SPIFFE ID. Check the latest events and pending request and active Grant counts. **Activity** records administrative authorization, consent, changes, review, withdrawal and expiry separately from Decisions.

## Configure the dedicated Gate

In addition to the [protected listener settings](workload-identity.md#direct-process-settings), set `OA_PROTECTED_GATE_CONFIG` to a private `routes.yaml` file. Each peer in `OA_SPIFFE_PEERS` needs exactly one binding. This file is independent of the compatibility Gate configuration.

```yaml
bindings:
  report:
    spiffe_id: spiffe://example.org/ns/agents/sa/research
    binding_id: reports
    assignment_revision: 1
    route: crm
servers:
  crm:
    url: https://crm.example.org/mcp
    account: sample
    credential_file: provider-token
    tools:
      lookup: {permission: read}
```

For a personal assignment, add `delegation_id` alongside `assignment_revision` in `bindings.report`. For example, `delegation_id: 99a71402-f806-4c83-ac3e-b667eccd9425` illustrates the format. Use the actual active ID from **Agents**. Omit the field for automation. The ID is a reference, never a bearer credential. Update it and restart the Gate after renewal. Configure only tools within the accepted Scope. Readiness fails if even one configured tool lacks authority.

Mount the provider credential file next to the configuration. Use a protected connection to the provider. Give each tool an explicit Permission. The dedicated Gate rejects preview mappings and serves local discovery for the configured tools. Its downstream transport uses stateless MCP. It does not forward origin session headers, progress streams or arbitrary tool metadata. Replace the example URL and selectors with an isolated test provider. The [chart instructions](../charts/open-approval/README.md#activate-dedicated-automation) describe the matching Secret and network policies.

## Enroll a dedicated Runtime for direct actions

The reviewed route below works without enrollment. To allow exact actions without a Decision, follow the [activation and recovery procedure](upgrade-recovery.md#activate-policy-dispatch). Only after enrollment, set `authorization_contract: policy-dispatch-v1` on the matching Gate binding. Declare each tool's Permission in the Gate and use the [enrolled contract](../api/protected-v2.md#enrolled-operations).

An exact direct rule still requires a verified workload and current registration. A personal Runtime also needs its Standing Delegation and separate consent for the action and provider account. Confirm these in [Agents](runtime-registration.md#direct-access-and-pause). Direct calls skip the review steps below. The Gate still needs a fresh Authorization and one successful dispatch claim. The same UUID and result handling rules apply.

## Follow one request

See [Check an agent's authority and withdraw access](identity-evidence.md) for verification labels, assignment history and revocation controls.

Send this JSON-RPC message over the dedicated client's authenticated connection to `POST /crm/mcp`. Use a fresh UUID string for the request ID.

```json
{"jsonrpc":"2.0","id":"92ac9fc4-b45b-49ae-9476-b0ac2598fc20","method":"tools/call","params":{"name":"lookup","arguments":{"code":"abc"}}}
```

1. With no covering Grant, the Gate returns an `approval_pending` tool result with an inbox link. The provider has received no call.
2. Sam checks the request and approves the exact call once. This records a Decision. Retrying the first ID observes that request and cannot spend the Grant.
3. Submit the same call with a **new UUID**. The Gate verifies the current client, obtains Authorization and wins a single dispatch claim before contacting the provider. It checks the origin and current authorization again before returning the result.
4. A transport retry reuses the same UUID. A retry can recover an eligible Authorization. Only the winner of the dispatch claim may call the provider. If a reply is lost, a repeat delivery cannot recover provider output. A crash after claiming dispatch may leave zero executions. Investigate uncertain writes and settle them before trying another operation.

**Stop on `result_unavailable`.** The Gate contacted the provider but could not complete the final result check. It withheld the response. The operation may have run. Do not retry with the same or a new UUID. Check the provider's records before taking further action. Reads like `lookup` have no Outcome. For writes, also check the Outcome. A failed Outcome report leaves the dispatch claim in place for reconciliation.

See [protected service diagnostics](workload-identity.md#diagnose-protected-service-calls) and the [v2 protocol](../api/protected-v2.md) for status, waits, cancellation, retry and Outcome handling.

## Containment and rollback

Follow the [upgrade and recovery procedure](upgrade-recovery.md) to check the stored minimums, close a failed route and verify recovery.

Use [Emergency Disable](runtime-registration.md) to stop work immediately. A Kill Switch also blocks previously issued protected Authorizations, including the gap between Grant consumption and dispatch. Already dispatched work can still produce an Outcome. Neither resume nor routine proof renewal restores revoked Grants.

Rolling back the chart leaves the stored minimum in force. An incompatible replica cannot serve protected work. Keep the route closed and roll forward with a compatible service, correct registration and current revision. The database version marker protects against obsolete binaries. Database principals and the Gate software remain trusted. Do not grant an old binary a role that bypasses row security or inject the current version marker on its behalf. The migration refuses to remove an activated floor.

## Reproduce

Run `go test -race -count=1 -run '^Test(Standing|Protected)' ./internal/app` with Docker and the repository's Go toolchain. Repeat with [real SPIRE](workload-identity.md) using `scripts/check-spire.sh 1.16.1` and `scripts/check-spire.sh 1.17.0`. The tests use temporary PostgreSQL databases, synthetic OIDC profiles and a provider that counts calls. They do not require an existing cluster.
