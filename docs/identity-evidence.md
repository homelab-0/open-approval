# Check an agent's authority and withdraw access

Suppose a reporting assistant asks to run `crm.lookup` for Alice. Before approving, check who sent the request, who allowed the assistant to ask and what the resulting Grant would cover.

## Inspect a request

Open the request from **Inbox**. Check the Requester (Runtime), Represented User, exact action, resource if present, Permission and provider account. **Inspect identifiers and exact call** shows the call digest, Policy version and stable identifiers. **Reviews** shows who can decide a pending request and who actually decided it.

The name marked **(you)** comes from your own sign-in. Other people appear under their Policy handles. Open Approval keeps those handles in the Audit Trail. A profile name change does not move an assignment or rewrite a Decision.

Select the verification link on the request to inspect **Identity at request time**.

| Inbox label | What the service established |
| --- | --- |
| Credential only | The compatibility Integration used a credential. Open Approval did not verify an originating workload or chat session. |
| Standing Delegation | An authenticated MCP Gate checked the registered workload. The Person's consent allows requests even while signed out. |
| Interactive Delegation | Open Approval also verified the Originating Session with its Session Authority. Compare the short session references to distinguish similar requests. For a shared Tool Gateway, check its identity and route separately from the confirming Runtime. |
| Automation | A verified workload requested the action without representing a Person. Policy still governs review. |
| Evidence unavailable | A protected request predates the identity snapshot in migration 00021. Any recorded Delegation ID remains visible. The current registration cannot establish historical workload identity. |

For protected requests, compare the SPIFFE IDs, binding and assignment revision with the registration. Verification describes the request when admitted. Consent can change, and an interactive session may have ended since then. An ended session keeps its historical reference.

A configured provider account label is **unverified**. A compatibility Integration may report account verification. Neither the account label nor a verified workload establishes independent proof of provider account ownership.

## Inspect the current assignment

Open **Agents**, or follow **Inspect assignment** on a matching request. Check the expected identities, registration source, revision, permitted actions and Permission ceiling. **Last verified request** opens the most recent retained request for that assignment. A registration can exist before the first verified request.

For personal access, compare who authorized the proposal with who accepted it. Only the named Person can accept it. Check the accepted Scope and expiry, which may be narrower than the registration. Acceptance allows the agent to ask. Each action still follows the review rules.

A Person can inspect their own assignments. A Tenant administrator can inspect all assignments in that Tenant, including automation. Being a Reviewer alone grants no access to another Person's Agents page. Direct links enforce the same rules as the list.

## Choose what to stop

| Control | Who can use it | Effect |
| --- | --- | --- |
| **Revoke this Grant** on a request | Represented User, currently eligible Reviewer or Tenant administrator | Stops future use of this Grant. Other Grants and personal consent remain in place. |
| **Narrow access** on Agents | Represented User or Tenant administrator | Removes actions or lowers the ceiling and ends work outside the remaining Scope. |
| **Revoke consent** on Agents or a matching request | Represented User or Tenant administrator | Cancels pending work, revokes Grants across the assignment's sessions and withdraws open renewal proposals. |
| **Withdraw consent** for a direct action | Represented User | Stops that exact direct permission. Other consent and the underlying Delegation can remain valid. |
| **Pause Runtime** | Represented User or Tenant administrator | Blocks an enrolled Runtime even when it has no Grants. Only an administrator can resume it. |
| **Disable Runtime** on Agents | Represented User or Tenant administrator | Stops the registration. Only an administrator can re-enable it. Personal access requires fresh consent. |

Revocation cannot undo a call already dispatched to a provider. If the registration changed while the page was open, reload it and check the new revision before acting.

## Trace the result

In **Activity**, expand **Record IDs**. Follow the binding, revision and Delegation from administrative authorization through personal consent. Then match the request, Reviewer Decision, Grant and execution Authorization. On an [enrolled Runtime](runtime-registration.md#direct-access-and-pause), **Allowed by Grant** identifies the Grant used. **Allowed by Policy** identifies the Policy version and rule IDs that allowed the call without a request, Decision or Grant.

Match the Authorization ID to the dispatch claim. A control that stops a write before its claim records `dispatch.cancelled` with `not-executed`. After a claim, a missing result or an unknown Outcome requires a provider check before another attempt. A Grant may never be used. Check the Outcome before concluding that a provider action ran.

People see events involving them. Administrators can filter and export their Tenant's Audit Trail. The short session reference is for comparison only. The evidence view and audit records exclude reusable session proof, credentials and raw tool arguments.

See [personal pairing](protected-operations.md#pair-a-personal-runtime), [session checks](interactive-sessions.md) and [shared gateway confirmation](shared-gateway.md). To run the synthetic browser and audit tests with Docker available, use the following command from the repository root.

```sh
go test -race -count=1 -run 'TestIdentityView|TestOIDCProfile_RequestShowsViewerName' ./internal/app
```
