# Run a dedicated automation Runtime through the protected MCP Gate

This development build supports one dedicated workload per Runtime and one fixed provider connection per binding. A named Reviewer must still approve the action. **Automation represents nobody.** A personal registration cannot use this path without [Delegation](https://github.com/homelab-0/open-approval/issues/93). Interactive sessions and shared gateways remain disabled.

Use a disposable environment and synthetic data. The [Kubernetes acceptance proof](https://github.com/homelab-0/open-approval/issues/94) and signed release checks are separate.

## Before activation

1. Use separate migration and service logins. The service needs a non-owner role subject to [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html). Upgrade the schema, service replicas and Gates. Keep credential traffic on separate Integrations.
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

Increment `runtime_revision` for registration and authorization Policy changes, including rule, floor and group edits. Increment the affected Runtime's `assignment_revision` as well when changing its workload, binding, Person or scope. A replacement ends the old assignment, cancels its pending requests, revokes active Grants and invalidates previous Authorizations. A routine SVID renewal under the same identity requires neither change. Retired Runtime IDs cannot be reused.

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

Mount the provider credential file next to the configuration. Use a protected connection to the provider. Give each tool an explicit Permission. The dedicated Gate rejects preview mappings and serves local discovery for the configured tools. Its downstream transport uses stateless MCP. It does not forward origin session headers, progress streams or arbitrary tool metadata. Replace the example URL and selectors with an isolated test provider. The [chart instructions](../charts/open-approval/README.md#activate-dedicated-automation) describe the matching Secret and network policies.

## Follow one request

Send this JSON-RPC message over the dedicated client's authenticated connection to `POST /crm/mcp`. Use a fresh UUID string for the request ID.

```json
{"jsonrpc":"2.0","id":"92ac9fc4-b45b-49ae-9476-b0ac2598fc20","method":"tools/call","params":{"name":"lookup","arguments":{"code":"abc"}}}
```

1. With no covering Grant, the Gate returns an `approval_pending` tool result with an inbox link. The provider has received no call.
2. Sam checks the request and approves the exact call once. This records a Decision. Retrying the first ID observes that request and cannot spend the Grant.
3. Submit the same call with a **new UUID**. The Gate verifies the current client, obtains Authorization and wins a single dispatch claim before contacting the provider. It checks the origin and current authorization again before returning the result.
4. A transport retry reuses the same UUID. A retry can recover an eligible Authorization. Only the winner of the dispatch claim may call the provider. If a reply is lost, a repeat delivery cannot recover provider output. A crash after claiming dispatch may leave zero executions. Investigate uncertain writes and settle them before trying another operation.

The [v2 protocol](../api/protected-v2.md) describes status, waits, cancellation, retry and Outcome handling.

## Containment and rollback

Use [Emergency Disable](runtime-registration.md) to stop work immediately. A Kill Switch also blocks previously issued protected Authorizations, including the gap between Grant consumption and dispatch. Already dispatched work can still produce an Outcome. Neither resume nor routine proof renewal restores revoked Grants.

Rolling back the chart leaves the stored minimum in force. An incompatible replica cannot serve protected work. Keep the route closed and roll forward with a compatible service, correct registration and current revision. The database version marker protects against obsolete binaries. Database principals and the Gate software remain trusted. Do not grant an old binary a role that bypasses row security or inject the current version marker on its behalf. The migration refuses to remove an activated floor.

## Reproduce

Run `go test -race -count=1 -run '^TestProtected' ./internal/app` with Docker and the repository's Go toolchain. Repeat with [real SPIRE](workload-identity.md) using `scripts/check-spire.sh 1.16.1` and `scripts/check-spire.sh 1.17.0`. The tests use temporary PostgreSQL databases, synthetic OIDC profiles and a provider that counts calls. They do not require an existing cluster.
