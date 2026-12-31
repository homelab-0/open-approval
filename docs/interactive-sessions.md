# Verify an interactive Originating Session

Open Approval checks three separate facts before a chat request can use a Grant.

1. The authenticated MCP Gate observed the registered Runtime and exact call.
2. An administrator authorized that assignment and the enrolled Person consented to its scope in the inbox.
3. A trusted Session Authority confirms the originating chat login and the exact Attempt directly to the service.

This is the [v2 service contract](../api/protected-v2.md#interactive-delegation) and a [Go library for the chat backend](../sessionauthority/authority.go). To use the packaged Gate with interactive sessions, also configure [shared gateway confirmation](shared-gateway.md). An interactive assignment cannot use a dedicated MCP route.

## Reproduce the checks

With Docker running and the Go version from `go.mod`, run the following from the repository root.

```sh
go test -race -count=1 -run '^TestInteractive' ./internal/app
scripts/check-chart.sh
```

The [tests](../internal/app/interactive_test.go) start PostgreSQL, disposable OIDC applications and local SPIFFE Workload API fixtures. They exercise signed logins and mutual TLS between the Gate client, service and Session Authority. They need no external tenant, cluster or provider.

Two simultaneous Alice logins issue identical calls on different service replicas. Before the second approval, only the first session can use its Grant. After both approvals, the test checks PostgreSQL for two separate request, Decision, Grant and Authorization chains. Exactly one has a dispatch marker. A second test interrupts verification before commit, after a wait, on use, replay, dispatch and result release. Renewing valid evidence recovers one Authorization with one consumption. These tests stop at the service boundary. Provider counts belong to the end-to-end gateway proofs.

## Pin the two identities

Use a separate test Integration and a new personal Runtime. Apply migration `00019` with the owner role and upgrade all replicas before enabling this mode. Use the [protected service prerequisites](protected-operations.md#before-activation).

Independently verify the inbox and chat sign-ins for the same Person before recording the association in trusted Tenant Policy. For example, check authenticated records from both applications against an administrator-reviewed directory association. Pin the exact issuer, chat client and subject to the enrolled Person. Different applications can receive pairwise subjects for the same account. Email and display name cannot establish this link. See [OpenID Connect claim stability](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability).

```yaml
tenant: example
people:
  alice: {subject: inbox-alice}
  sam: {subject: inbox-sam}
admins: [sam]
integrations:
  tools:
    gate_spiffe_id: spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate
runtime_revision: 1
runtimes:
  tools:
    report:
      type: personal
      person: alice
      workload:
        spiffe_id: spiffe://example.org/ns/agents/sa/report
        binding_id: reports
        assignment_revision: 1
        route: crm
        account: sample
        actions: [crm.lookup]
        ceiling: read
        interactive:
          authority: spiffe://example.org/ns/chat/sa/sessions
          issuer: https://issuer.example.org
          client_id: chat
          subject: chat-alice
rules:
  - match: {action: crm.lookup}
    requirements: [[sam]]
```

For a shared Tool Gateway, include the gateway fields in the initial assignment as shown in [the shared configuration](shared-gateway.md#register-the-route). A chat subject never becomes an inbox login alias. An issuer and subject can identify only one Person across the loaded Tenants. All of a Person's Runtimes using the same chat issuer and client must agree on the chat subject. The mapping belongs to the assignment. Changing it requires higher Runtime and assignment revisions and new consent. Once registered as interactive, this Runtime cannot switch to background access. Use a separately registered Runtime and explicit Standing Delegation for that purpose.

Sam proposes the assignment on **Agents**. Alice uses her own inbox login to review and accept **Interactive Delegation**. The proposal duration caps consent across sessions and uses the existing `standing_days` and `max_standing_days` limits. Every call also requires a live chat session and evidence valid for at most five minutes. Sam still reviews the action.

## Connect the authority

Give the chat backend a dedicated SPIFFE identity, separate from all Runtimes, Gates and the service. Configure the service with `OA_SESSION_AUTHORITY_URL=https://sessions.chat.svc:8443` and `OA_SESSION_AUTHORITY_ID=spiffe://example.org/ns/chat/sa/sessions`. The origin has no credentials or path. With the [chart](../charts/open-approval/README.md), add this to the existing protected workload values.

```yaml
workload:
  sessionAuthority:
    namespace: chat
    serviceAccount: sessions
    url: https://sessions.chat.svc:8443
```

The chart derives the authority ID from the workload trust domain. It configures only the service. Run the backend separately, allow the service to reach its dedicated TLS port, and restrict inbound access to that service. No browser, model, tool selector or gateway chooses the verification endpoint.

In the trusted backend, use the [sessionauthority package](../sessionauthority/authority.go).

1. Verify login state, exchange the OIDC authorization code with PKCE and call `VerifyLogin` with the configured issuer's verifier for the chat client and the original nonce. Keep the resulting Session in authenticated server-side storage. Each login gets a fresh correlation ID unrelated to its browser cookie.
2. Before selecting tool credentials, call `Session.Bind` with the independently established intent. Store the returned Attempt immutably under that Session. Derive the Person from login state and the Runtime from the trusted assignment. Include the intended Gate, service audience, assignment, scope, exact call digest, operation, key and target IDs. Never resolve the current session from a reference returned by a selector.
3. Supply `New` with the local Workload API socket, the backend's SPIFFE ID, the exact Open Approval service ID and a `Lookup` callback. Serve its handler on a dedicated TLS listener using `ServerTLS()`. Every replica must see the same authoritative state. Read both records on every call. A zero Attempt ID requests login status only.
4. Retain a termination record with the original verified identity after logout or revocation. Return `Ended` for confirmed termination, including revocation. An expired Session also ends access. Issue fresh Attempts only within the same active Session. Never extend a consent deadline or reuse a Session ID for a new login.

## Failure and recovery

If the backend cannot reach its session store, return or wrap `sessionauthority.ErrUnavailable` from `Lookup`. The authority returns HTTP 503 to the verified service. Unknown records, invalid proofs and other lookup errors still return 403. Existing adapters need to opt in to the outage signal.

If the store becomes unavailable after dispatch, the Gate withholds the result and returns `result_unavailable`. The provider may have acted. Do not retry. Check the provider's records and, for writes, the Outcome.

The service checks the authority on admission, every wait observation, before commit, on Grant use, replay, dispatch and result delivery. Decisions also require a live originating login. The recorded approvers must still satisfy current Reviewer requirements for use and recovery. Signing out of the inbox alone leaves the chat login intact.

Missing configuration, expired proof, mismatched identity or unavailable verification blocks access. A temporary outage leaves pending work and Grants available for a later verified retry. A confirmed end cancels only that session's pending requests, revokes its active Grants and blocks recovery permanently. The expiry sweep also checks idle sessions with outstanding work. A delayed active response cannot reverse a recorded end. The original Gate can still report Outcomes for already dispatched work.

The database keeps opaque correlation IDs and termination records to prevent reuse. The Audit Trail uses a hash of the session reference for correlation. Keep OIDC tokens and cookies inside the backend and keep raw evidence out of tool arguments, logs and reports.
