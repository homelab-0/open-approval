# Register and operate Runtimes

A Person signs in through OIDC. Tenant Policy maps the verified subject to a Person. For each call, the trusted backend selects that assistant's Gate token. The Gate matches the token to a Runtime and sends its ID and the matched credential ID over the authenticated Integration. The service resolves the Represented User from Policy. Rules determine who can approve, including independent Reviewers. The Decision records who actually approved.

Give each assistant a separate token and Runtime ID, even if two assistants represent the same Person. A backend that selects another person's valid token can act as that Runtime. Restrict the Integration credential to the Gate and test the backend's selection independently.

For SPIFFE deployments, see [protected operations](protected-operations.md).

## Inspect and control a Runtime

Open **Agents** and search by Runtime, Person or SPIFFE ID. Tenant admins see all current registrations. A Represented User sees their own. A Reviewer can review an eligible request without gaining control of the Runtime. Check the Integration and Runtime IDs together. A credential identifies a registration. For a workload, compare the expected SPIFFE IDs, binding, connection and assignment revision with the intended deployment.

The card shows review rules, direct actions, pending requests, active Grants and the last recorded Authorization. Follow **View Activity** to correlate the Authorization ID with its dispatch and Outcome. A successful Authorization alone cannot establish whether a provider made a change.

### Direct access and pause

These controls apply only to Runtimes enrolled in the new authorization contract. Loading a Policy does not enroll a Runtime. Existing routes keep their review flow. See the [example Policy](../examples/policy-dispatch/README.md) for direct reads, reviewed changes, explicit denials and one-time fallback.

- **Allow direct actions** requires a recent sign-in by the Represented User. Confirm the exact connection, account, action, Permission and duration. For credential access, the Represented User supplies the provider account ID. A workload uses the assigned account and requires an accepted Delegation. Its consent ends no later than the earlier of delegation expiry and the registration review deadline.
- **Withdraw consent** removes one direct permission. A valid Delegation can still allow the Runtime to request review. Automation represents nobody and has no personal consent form.
- **Pause Runtime** works even with zero Grants. It cancels pending requests, revokes Grants and blocks new calls for this Runtime. It preserves otherwise valid consent. Check the provider for calls already dispatched. Only an admin can resume, and resuming requires fresh calls.
- **Disable Runtime** also ends consent. Re-enabling requires an admin and does not restore consent.

## Fresh installation

For a complete example, see [Enroll people and register Runtimes](deployment.md#enroll-people-and-register-runtimes). Add these fields to the Tenant Policy. Replace both placeholders with distinct credential IDs. Define the Integration, people and approval rules in the same file. An automation Runtime omits `person` and needs a rule with eligible Reviewers.

```yaml
runtime_revision: 1
runtimes:
  mcp-gate:
    alice-assistant:
      type: personal
      name: Alice's assistant
      person: alice
      credential_ids: ["<alice-credential-id>"]
    reports:
      type: automation
      credential_ids: ["<reports-credential-id>"]
```

For each Runtime, take the corresponding SHA-256 verifier from the Gate's `runtimes.<id>.token_sha256` list. Pass only that 64-digit hex value on standard input.

```sh
printf '%s\n' "$GATE_TOKEN_SHA256" | open-approval runtime credential-id
```

Put the resulting public ID in Policy. Keep tokens and their verifiers out of the registration list. A credential ID is unique across the installation and cannot be reissued. The ID is outside the Invocation digest so routine rotation preserves pending requests and active Grants.

## Upgrade existing installations

Schema migration 14 changes the API and database writer contract. Migration 15 adds [identity adoption](identity-recovery.md#upgrade-an-existing-installation). If you have already applied migration 14 and initialized Runtime registrations, skip `runtime adopt` and perform identity adoption alone. Plan a maintenance window. A fresh installation skips adoption.

1. Drain protected traffic and stop old Gates and service replicas. Back up PostgreSQL and preserve the active Policy and Gate configuration. Include any persistent demo state. The demo seed leaves existing files in place.
2. Verify each active Integration, Runtime ID, Person assignment and credential against the trusted deployment inventory. Keep existing IDs. Resolve ambiguous assignments before proceeding. Add the fields above and update all Integration clients to supply `invocation.credential_id`. Review the exact YAML bytes that the service will read, including the final newline.
3. In a restricted operator environment, set `OA_DATABASE_URL_FILE` to the service connection file and `OA_MIGRATION_DATABASE_URL_FILE` to the owner connection file. Set `OA_POLICY_DIR` to the directory containing the exact mounted YAML and `OA_OIDC_ISSUER` to the verified deployment issuer. Run the new binary's migration once, then adopt each existing Tenant separately. For example, for the household Tenant run

   ```sh
   open-approval migrate
   hash=$(sha256sum "$OA_POLICY_DIR/household.yaml" | cut -d' ' -f1)
   open-approval runtime adopt household "$hash"
   open-approval identity adopt household "$hash"
   ```

4. Start the new service with the reviewed Policy. It checks the exact document hash and active assignments before serving. A mismatch requires investigation. A verified baseline preserves pending requests, valid Grants and outstanding Outcomes. Verify readiness and start the updated Gates before restoring traffic. On Helm, complete adoption before relying on the service rollout. The chart's migration Job alone cannot verify your inventory.

## Change a registration

Increase the Tenant's positive `runtime_revision` every time the complete `runtimes` mapping changes, including removal. Identical reapplication is safe. Older revisions and conflicting content at the same revision are refused. Roll back unrelated Policy edits by retaining the current Runtime list and revision. To reverse an assignment, use a higher revision and fresh credentials.

- Rename by editing `name`. Keep the map key stable. Removing a Runtime permanently reserves its ID within that Integration. A replacement may reuse the display name with a fresh ID and token.
- Rotate by declaring `credential_ids: [new_id, old_id]` and loading both token verifiers at the Gate. Wait for both rollouts before switching clients. The outgoing credential expires one hour after Policy activation at the latest. Another reload cannot extend it. Remove it from Policy at a higher revision and from the Gate. Stale replicas can refuse work during rollout.
- Set `enabled: false` to disable. Disablement, reassignment, removal and credential compromise cancel pending requests, revoke active Grants and block successful Authorization retries. Enabling again requires fresh approvals. Reassignment also requires fresh credentials. An unrelated temporary Scope restriction can still be lifted.
- Report late Outcomes against the original Authorization even after retirement. An in-flight call might already have reached the provider. Reconcile unknown Outcomes before retrying execution.

## Roll the Gate and service independently

After the migration baseline, either component can go first during ordinary rotation. Suppose revision 7 accepts only credential A.

1. Prepare B and derive its credential ID. At revision 8 put B first and A second in the Runtime's `credential_ids`. Mount both verifiers at the Gate and restart it. If Policy goes first, the old Gate cannot authenticate B. If the Gate goes first, the service refuses B until revision 8 applies. Keep using A until both sides are ready. The overlap clock starts when Policy activates.
2. Switch the Tool Gateway connection to B and verify the observed Runtime. At revision 9 remove A. Remove A from every Gate and restart. A stale Gate may still recognize A but the service will refuse it. Check a fresh call with B. Finish within the one-hour overlap.
3. For reassignment, stop dispatch first. Verify the new Person independently. At a higher revision replace the Person and **all** credential IDs together, without overlap. Replace the Gate verifier and backend assignment. Keep the route closed until every component agrees. Require fresh review. For retirement, remove the entry at a higher revision and delete the external connection and secret.

## Emergency containment

Use a named PostgreSQL login with membership in the table owner role through the operator connection above. Restrict that connection to the operator process. The Audit Trail records the database login for commands and the Policy source, version and hash for declarative changes.

```sh
open-approval runtime disable household mcp-gate alice-assistant
open-approval runtime revoke household mcp-gate alice-assistant "$COMPROMISED_ID"
```

Disable blocks the whole Runtime across restarts and Policy updates. Revoke permanently blocks the specified credential. Other valid credentials can still request new approvals unless the Runtime is disabled. Remove the compromised credential and deploy its replacement. To lift emergency disablement after verification, supply the current applied revision.

```sh
open-approval runtime resume household mcp-gate alice-assistant "$CURRENT_REVISION"
```

Operator resume leaves Policy disablement, inbox pauses and earlier revocations intact. The inbox Kill Switch revokes active Grants on existing routes. For enrolled Runtimes it also [pauses the Runtime](#direct-access-and-pause).

### Example incident

Suppose `alice-assistant` at revision 7 has a leaked Gate token. Set `COMPROMISED_ID` to the registered credential ID. Run the disable and revoke commands above **before** removing the credential from Policy. Stop the backend route, retire its Tool Gateway token and check for outstanding provider calls. If the human account may also be compromised, [suspend that Person](identity-recovery.md#replace-a-sign-in).

Commit the full mapping at revision 8 with only a new credential ID for this Runtime. Keep `enabled: true` for the intended post-incident state. Install only the new verifier at the Gate and provision a new restricted connection. Emergency suspension still blocks dispatch. Inspect the Audit Trail for the operator events and applied revision. Confirm that a call through the replacement route is blocked while suspended.

After checking the mapping, set `CURRENT_REVISION=8` and run the resume command above. A stale revision fails. Verify the compromised credential still fails and the replacement must obtain fresh approval. A Git revert cannot clear the database suspension, unretire a credential or recreate a revoked Grant. Keep the newer mapping when reverting unrelated changes.
