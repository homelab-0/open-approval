# Identity Recovery

Open Approval identifies a sign-in by its verified OIDC issuer and subject. Each Tenant Policy names people by handle. PostgreSQL assigns each Person an immutable UUID and reserves their previous identities. Removing a Person ends their sessions and linked accounts. Re-adding the same handle and binding restores membership for the same Person. Give a different human a new handle and follow the [Runtime reassignment procedure](runtime-registration.md#change-a-registration).

Use recovery when the **same human** needs a replacement account or issuer. Policy still determines membership, admin access and Reviewer eligibility. Changing an existing subject or its effective issuer in Policy alone fails at startup. A running service rejects that edit and retains its last authorized Policy. Suspended identities remain blocked even on replicas with old Policy.

## Operator environment

Use the verified binary matching the deployed image in a restricted environment. The examples assume it is on your PATH. Set these variables from the deployment and mounted secrets.

| Variable | Value |
| --- | --- |
| `OA_DATABASE_URL_FILE` | File containing the regular service connection URL |
| `OA_MIGRATION_DATABASE_URL_FILE` | File containing the named operator's connection URL with membership in the PostgreSQL table owner role |
| `OA_POLICY_DIR` | Directory containing the rendered Tenant YAML files the service reads |
| `OA_OIDC_ISSUER` | Exact deployment issuer used when a Policy entry omits `issuer` |

The command takes the operator from PostgreSQL's authenticated session user. Use the same individual login for both steps. A shared Job account identifies only the Job. Keep the operator connection out of ordinary service pods. The commands accept no caller-supplied authorizer.

## Upgrade an existing installation

Fresh databases initialize from trusted initial Policy. For an existing database, stop old service replicas and Gates, drain traffic and back up PostgreSQL before migration. Check each active handle and verified issuer and subject against trusted records. Resolve ambiguous assignments first. The highest stored document version can be inactive after a rollback.

Run `open-approval migrate` once. For a deployment predating migration 14, complete [Runtime adoption](runtime-registration.md#upgrade-existing-installations) as part of the same upgrade. Migration 15 requires the following identity adoption once per existing Tenant before starting the new service.

```sh
hash=$(sha256sum "$OA_POLICY_DIR/household.yaml" | cut -d' ' -f1)
open-approval identity adopt household "$hash"
```

Adoption pins the reviewed YAML bytes and effective deployment issuer. A mismatch blocks startup. Start the service with that same configuration, check readiness and inspect each expected Person with `identity status` before resuming traffic. Unchanged members retain their sessions. Unknown sign-ins have no Tenant access.

## Replace a sign-in

1. Verify the replacement issuer and subject through a fresh OIDC sign-in. Establish continuity through the trusted original account, identity-provider administration or an independently established channel. When compromise is suspected, use evidence independent of the affected account. Email or display name alone cannot establish continuity. Verify any separate chat identity with its own authenticated session and trusted account records. Check the [independent session mapping](deployment.md#connect-a-shared-chat-platform) for every assistant.
2. Inspect the target and record its UUID and current revision.

   ```sh
   open-approval identity status household alice
   ```

3. Prepare a private JSON file with a new operation UUID, the exact current and replacement bindings and the status values. The following example uses synthetic data. Keep the file available for retries, outside Git, Helm values and logs.

   ```json
   {
     "operation": "44444444-4444-4444-8444-444444444444",
     "tenant": "household",
     "handle": "alice",
     "person_id": "33333333-3333-4333-8333-333333333333",
     "revision": 1,
     "current": {"issuer": "https://id.example.org", "subject": "alice-subject"},
     "replacement": {"issuer": "https://id.example.org", "subject": "alice-replacement"},
     "reason": "account-replacement",
     "change": "OPS-24",
     "compromise": false
   }
   ```

   Use `account-replacement`, `issuer-migration` or `suspected-compromise` for the reason. The change reference is a public ticket key such as `OPS-24` or a full lowercase Git SHA-1. Exclude personal data, credentials and proof. For suspected compromise set both `reason: suspected-compromise` and `compromise: true`. The flag controls additional cleanup of other people's work.

4. Commit suspension before changing Policy. This reserves the replacement identity and blocks both identities, Discord Decisions and new calls for all of Alice's personal Runtimes. Invalidate the old chat sessions and connections in the external backend. Keep that route closed until the new mapping is verified.

   ```sh
   open-approval identity suspend < /secure/recovery.json
   open-approval identity status household alice
   ```

5. Check for `suspended` and the expected operation UUID. Deploy the replacement issuer and subject for the same handle. Keep other memberships and Runtime registrations unchanged. When migrating a deployment issuer, explicitly pin other people's existing issuers first. Only the configured deployment issuer can authenticate a new session. A temporary Policy rejection while the operator has yet to apply the replacement is expected.

6. Verify the rendered files and run the same intent with the replacement deployment issuer configured.

   ```sh
   open-approval identity apply < /secure/recovery.json
   open-approval identity status household alice
   ```

7. Check for `active`, the original Person UUID, the same operation UUID and an incremented revision. Wait for replicas to load the reviewed Policy. Verify the old session no longer works. Require a fresh sign-in and fresh approvals. If Discord is enabled, link again through Linked Accounts and verify the old link cannot decide a request. Confirm the external backend selects the correct Runtime before restoring its traffic.

## Interruption and audit

If the command loses its response, inspect status and repeat the same command with the original file and login. A completed retry has no effect. A failed replacement leaves suspension in force. Resolve the failure and resume the same operation. A Policy revert cannot lift suspension or restore the previous binding.

Replacement, session invalidation, unfinished link cleanup, Discord unlinking, cancellations, revocations and the completion event commit together. The Audit Trail records `identity.adopted`, `identity.suspended` and `identity.recovered` with operator attribution. Recovery events include the Person ID, change reference, operation, reason and revision. Subjects and authentication evidence stay out of these events.

Routine recovery preserves a Reviewer's previous Decisions on other people's requests, including partial approvals. The same Person cannot vote again. With `compromise: true`, the operation also cancels pending requests and revokes active Grants associated with that Person's approvals. Neither mode removes historical Decisions. Continue reporting Outcomes for previously issued Authorizations. An unknown Outcome still blocks duplicate execution until it is settled.
