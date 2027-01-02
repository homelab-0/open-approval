# Upgrade and recover Open Approval

Check both compatibility requirements before choosing a Helm revision. [Workload identity](#upgrade-from-v020) sets a minimum for an Integration. [Policy dispatch](#activate-policy-dispatch) sets a minimum for the whole database and enrolls individual Runtimes. A Helm rollback leaves both requirements in PostgreSQL. Plan to **roll forward** if the previous binary cannot enforce either one.

## Before activation

1. Record the release name, namespace, Helm revision, known-good chart package checksum, [image digest and matching SPIRE registrations](#change-an-image-pinned-in-spire), Policy revision and assignment revisions. Preserve the corresponding configuration and Secret versions in the operator's secure store. Back up the database and check the restore procedure. A restore from before a withdrawal can lose the revocation.
2. Rehearse with the [disposable verification suite](#reproduce-the-rehearsal). Keep compatibility traffic on its own Integration, Runtime credentials, Gate, provider credentials and routes. Remove alternate access to the protected provider. Keep provider network controls in place independently of chart resources that a rollback could remove.
3. Pause new requests, reconcile outstanding writes and stop dispatch on the affected routes. Keep the original Gate able to report late Outcomes. Drain incompatible replicas and withdraw their access to the database and providers before activation. The test intentionally retains isolated v1 controls to exercise this failure case.
4. Use separate migration and service roles. The service must be a non-owner subject to row security. Never supply version markers on behalf of a binary. Upgrade the service before directing Gates to it.

## Activate Policy dispatch

Use this sequence for an upgrade from v0.3.1. A reviewed installation can stay on the default settings. The first successful `runtime activate` **permanently excludes v0.3.1 services from this database**, including services for other Tenants. The boundary takes effect before any direct calls. Removing the rules or restoring a Helm revision cannot undo it.

### Prepare and check rollback

1. Take the [precautions above](#before-activation). Save a backup you can restore in isolation. Record a pending request, an approved call, a cached response and any unresolved writes. Keep affected traffic isolated throughout the change.
2. Install the compatible service and both configured Gates with matching image registrations. Set `policyDispatch: true` in the [chart](../charts/open-approval/README.md) or `OA_POLICY_DISPATCH=true` on a standalone service. Keep the current Policy, Gate configuration and Runtime revisions unchanged. The migration Job applies the schema. Preparing the service leaves enrollment and the database minimum unchanged.
3. Check the operator status below. Before the first activation expect `minimum=0 enrolled=false`. Exercise both reviewed paths with synthetic calls. Check request identities, prior Decisions, provider effects and work still awaiting settlement. In a rehearsal, roll back to the saved v0.3.1 revision, confirm actual calls and data, then return to the prepared build. A successful Helm status alone cannot establish compatibility.
4. Confirm all services use the compatible build and restricted database login. Check every Gate and client supports the new contract. Drain older processes, including long polls and background workers. Keep tools isolated until the new routes and consent are verified.

### Enroll one Runtime

Run the matching CLI in a restricted operator environment. Use `OA_DATABASE_URL_FILE` for the service connection and `OA_MIGRATION_DATABASE_URL_FILE` for the owner connection. The owner can check the stored state even if the service cannot start. Never mount its credential into the service or a Gate.

```sh
open-approval runtime status lab tools alice-personal
```

Compare `revision` with the reviewed `runtime_revision`. The following example assumes revision 1. Stop on a mismatch. Run the next command only when ready to give up rollback to v0.3.1.

```sh
open-approval runtime activate lab tools alice-personal 1
open-approval runtime status lab tools alice-personal
```

Verify `minimum=2 enrolled=true` and the `runtime.activated` event before sending work. Activation commits the minimum, enrollment and audit entry together. Repeating the command at the same revision preserves pause and consent. Other Runtimes keep their reviewed routes until enrolled individually. Keep `policyDispatch: true` on every service sharing this database from now on.

1. Set `authorization_contract: policy-dispatch-v1` on the matching `runtimes` entry in `gate.yaml` or `bindings` entry in `routes.yaml`. Roll out the new Secret and verify the running Gate. [Credential calls](../api/credential-v2.md) require a stable UUID request ID or UUID `Idempotency-Key`. [Protected calls](../api/protected-v2.md#enrolled-operations) use a UUID request ID. Preserve the ID for a retry of the same delivery. An old cached result or operation key cannot grant fresh access.
2. Exercise reviewed calls first. An identical pending call from before enrollment should return the original request ID when delivered with a fresh key. Verify that no call reaches the provider before review. After approval, submit the exact call with a new ID. Stage a [narrow direct rule](adr/0016-policy-backed-authorization.md#rule-evaluation) for the enrolled Runtime while ingress remains closed. Advance `runtime_revision` when the protected registration fingerprint changes. Declare the tool's Permission in the Gate. Each personal action stays blocked until the Represented User signs in again and accepts its exact terms under **Agents**. A prior Standing Delegation alone cannot enable direct access.
3. Verify a permitted call produces one provider effect, **Allowed by Policy**, a dispatch claim and, for a write, an Outcome. Expect no new request, Decision or Grant. Pause the Runtime even if it has zero Grants. Check a fresh call is blocked. Resume as an administrator and test with a new delivery ID. Withdraw one action and confirm only the remaining consent still works.

### Recover after activation

Isolate affected routes. Pause under **Agents** if available. If the service is down, keep ingress and provider access closed while you [roll forward](#roll-forward-and-verify) with the compatible contract and matching SPIRE registrations. Remove direct rules if needed and retain explicit reviewed rules for work that should still be allowed. Verify the minimum and enrollment again, including after rule removal. A released Gate can remain Ready while its service is refusing registration. Verify both routes, the audit chain and provider counters before reopening.

Keep uncertain writes blocked. Compare each one with the provider's own records before settling it. Treat a restore as disaster recovery. Reconcile external effects, spent Grants, withdrawals and audit history, and restore the required activation state before resuming traffic. Never clear the minimum to repair an upgrade.

## Upgrade from v0.2.0

Keep the original Helm release, namespace and database. Pin the verified chart and image digest. Preserve the separate compatibility Gate, its Secret and its credential Integration at each step. The [chart guide](../charts/open-approval/README.md#test-protected-listeners) explains how to restrict inbox and metrics access. Set both source lists explicitly from the first upgrade if you rely on existing network restrictions.

| Stage | Configuration | Check before advancing |
| --- | --- | --- |
| Baseline | Public v0.2.0 chart and image with a credential Policy | Approve one read through the installed credential Gate. Check the provider recorded one call. |
| Current binaries | Upgrade in place with `workload.enabled=false` and the unchanged Policy. The pre-upgrade Job migrates the database. | Confirm the image digests and repeat the credential read. No protected Gate should exist. |
| Transport | Set `workload.enabled=true`, trust domain and clients. Keep `workload.existingSecret` empty and `workload.servers` empty. Keep the credential Policy. | Verify the exact SPIFFE peers and authenticated health, then repeat the credential read. The protected Gate must report 503 on `/readyz/workload` and reject tool calls. |
| Policy activation | Load the [protected Policy](protected-operations.md) at a higher Runtime revision. Keep the Gate in transport-only mode. | Verify stored minimums, withdrawal of the migrated credentials and continued access through the separate credential Integration. |
| Operations | Complete any required personal pairing. Set `workload.existingSecret` to the routes Secret and configure matching `workload.servers`. | Verify the intended Gate endpoint and workload readiness. Repeat the compatibility read. Review a protected read, check one execution and confirm duplicates have no effect. |

**The point of no return is the first committed protected Policy registration for the Tenant.** The service records an Integration minimum of API v2 and workload trust. PostgreSQL then prevents v0.2.0 from updating the Tenant's Runtime registration. This happens even with no provider routes, consent or tool calls. The rehearsal starts a fresh v0.2.0 process immediately before and after this change. It requires a successful startup after migration and transport setup, then a registration refusal after activation. Never run these old-binary controls on a live database.

A pre-activation database restore discards **all changes since the backup**. This can remove minimums, requests, Decisions, Grant consumptions, Delegation withdrawals, Outcomes, idempotency records and audit events. An older snapshot can make previously withdrawn or spent access appear active again. Provider effects survive a database restore. Keep dispatch closed and reconcile authoritative records and external effects before resuming after any disaster recovery. Use a compatible roll-forward for an upgrade failure.

## Change an image pinned in SPIRE

**Plan the image and its SPIRE registrations as one change.** Helm restores the image from the selected revision. SPIRE registrations live outside the Open Approval chart. If a replacement Pod cannot obtain its identity, an upgrade or rollback with `--wait` can time out, even in transport-only mode.

1. Record the exact [selectors](workload-identity.md#prepare-the-three-identities) for the service and protected Gate separately. The compatibility Gate needs no registration. For each target platform, [check the image digest SPIRE attests](workload-identity.md#configure-the-listeners) against the verified release. It can differ from the index digest in `image.digest`.
2. Stage the new registrations before replacing Pods. When versions overlap, use separate entries for the two approved digests. Each requesting container must receive exactly one matching X.509-SVID. Preserve node, namespace, ServiceAccount and container restrictions. Never drop the image selector to make a rollout pass.
3. Allow time for the SPIRE agents to receive the entries. Verify [identity and workload readiness](workload-identity.md#interpret-health-and-readiness) on the replacement Pods. Retire superseded entries after the old Pods have terminated. Keep the matching registration definitions with the rollback revision.

## If a rollout fails

Keep affected traffic closed. Check the rollout and the actual running images, including terminating Pods. These commands use the example release `approval` in `approvals`.

```sh
helm history approval -n approvals
kubectl -n approvals get deployments
kubectl -n approvals get pods -l app.kubernetes.io/instance=approval \
  -o 'custom-columns=NAME:.metadata.name,READY:.status.containerStatuses[*].ready,IMAGE:.status.containerStatuses[*].image,IMAGE_ID:.status.containerStatuses[*].imageID'
kubectl -n approvals get endpointslices
```

An old Gate Pod can still serve traffic while its replacement waits for an identity. The service can pass `/readyz` without a usable workload identity. Compare the [image selectors](https://github.com/spiffe/spire/blob/v1.16.1/doc/plugin_agent_workloadattestor_k8s.md) from `IMAGE` and `IMAGE_ID` with the registrations for each service and protected Gate Pod.

Use a read-only operator connection to compare the affected Integration with the pre-rollout record. Adapt the synthetic name to the installation.

```sql
SELECT p.integration, p.minimum_api, p.minimum_trust, r.revision AS runtime_revision,
       w.runtime_id, w.assignment_revision
FROM protected_integrations p JOIN integration_tenants i USING (integration)
JOIN runtime_sets r USING (tenant)
LEFT JOIN workload_bindings w USING (integration)
WHERE p.integration = 'tools';
```

- Expect `2` and `workload` for an activated Integration. A missing registration, lower minimum or unexpected revision requires investigation before traffic resumes. Do not delete rows, reverse migrations or grant the service owner privileges.
- A previous release is suitable for rollback only if it supports the schema and all stored requirements, including Delegation, session and shared-gateway checks. If its Gate routes exceed current consent, [roll forward with corrected routes](#roll-forward-and-verify). Drain incompatible processes before switching revisions.
- For a compatible rollback, restore the matching SPIRE entries before running `helm rollback approval "$COMPATIBLE_REVISION" -n approvals --wait`. If a controller manages the rollout, revert the image pin and the corresponding registrations in its source configuration, even after an automatic Helm rollback. Remove entries for the failed image once its Pods have drained. Repeat the [recovery checks](#roll-forward-and-verify) before reopening traffic.
- If the controller renders a chart that predates pod DNS configuration, remove the entire top-level `dnsConfig` key from the controller's values. The older schema rejects it. A direct `helm rollback` uses the saved revision's values.
- If an incompatible rollback already happened, keep routes isolated. In the v0.2.0 rehearsal Helm reports the rollback deployed and the credential Gate becomes Ready. The old service fails startup because row security denies its registration update. Treat this as an outage. A storage error, an unavailable endpoint or a generic denial alone cannot prove that the minimum held.

## Roll forward and verify

1. Pin a compatible chart and image. Prepare the [Gate routes](protected-operations.md#configure-the-dedicated-gate) before running Helm. The Gate checks every configured tool for readiness.
   - If consent narrowed, remove tools outside the remaining Scope. Put the updated routes in a new Secret and set `workload.existingSecret` to its name so the replacement Pods load them.
   - If consent ended, keep traffic closed and stage the Gate in transport-only mode with `workload.existingSecret` and `workload.servers` empty. To restore that route, [propose and accept a new Delegation](protected-operations.md#pair-a-personal-runtime) and configure its new `delegation_id` before enabling operations.
2. Apply the prepared values with `helm upgrade approval "$CHART_PACKAGE" -n approvals -f "$RECOVERY_VALUES" --wait`. Confirm migration success, running digests, the stored minimums and the absence of stale serving replicas.
3. Require `/readyz/identity` to return 200 on each SPIFFE-enabled service and protected Gate. Verify an authenticated `GET /healthz` returns 204 through the Gate on a fresh connection. Keep traffic closed if these checks fail by the rollout deadline.
   - In transport-only mode the Gate must still return 503 on `/readyz/workload` and refuse tool calls.
   - For active routes, require `/readyz/workload` to return 200 on both the service and the protected Gate.
4. Inspect [Agents, Inbox and Activity](identity-evidence.md). Confirm revoked Grants remain revoked and old requests, cached successes and credentials cannot be reused. Compare actual provider records with outstanding unknown writes. Only settle a write once the provider establishes whether it ran. Revocation leaves this investigation possible.
5. For active protected routes, obtain a fresh review for one exact read. Verify the approved read executes once and its duplicate has no effect. Verify an explicitly separate compatibility route independently before opening it.

## Interrupted operations

- While evidence is valid, a routine certificate renewal can preserve a pending request. An expired connection must be replaced. An unavailable Session Authority blocks interactive use even when the workload certificate remains valid.
- If the local SPIRE agent becomes unreachable, [cached evidence](workload-identity.md#interpret-health-and-readiness) lasts at most five minutes from receipt of the last valid Workload API snapshot. Certificate expiry can shorten that window. Once evidence expires, expect identity and workload readiness to return 503 on the affected path. A SPIRE server outage can leave the agent serving snapshots.
- If the service response to an Authorization is lost, the Gate can return HTTP 503 even though the service has consumed a Grant. Keep the same operation key, exact call, assignment and session. Supply renewed evidence. A shared Runtime must prepare a new Attempt and obtain its own challenge. A different sign-in cannot recover the first session's operation.
- A normal approval is different. Repeating the ID of the pending request only observes it. Submit the intended execution with a fresh operation key after review.
- Once dispatch is claimed, losing a result never entitles the Gate to dispatch again. Check the provider before trying any new write. A successful Authorization does not prove execution.

## Reproduce the rehearsal

Use a clean checkout on a disposable Linux host with the [dedicated proof prerequisites](dedicated-proof.md) and Helm with OCI digest support. The verifier retrieves the published v0.2.0 image and chart by digest and checks the chart package hash. The [fixture](../e2e/kubernetes/recovery.py) uses generated credentials, two synthetic providers and its own ephemeral PostgreSQL instance. It deliberately stops components and runs an incompatible rollback inside an isolated kind cluster. Never point the fixture helpers at an existing installation.

```sh
go install sigs.k8s.io/kind@v0.32.0
export PATH="$(go env GOPATH)/bin:$PATH"
go test -race -count=1 -run '^TestConcurrentSharedRecoveryAfterLostAuthorization$' ./internal/app
scripts/build-local.sh
OA_RECOVERY_REPORT="$PWD/dist/recovery.txt" e2e/kubernetes/verify local recovery
e2e/kubernetes/verify local activation
```

The [activation fixture](../e2e/kubernetes/activation.py) pins the v0.3.1 image and chart by digest and checks the chart package checksum. It restores a backup into a separate database, runs a real Helm rollback before activation and repeats it after activation and after rule removal. It verifies the database refusal, calls both Gates and checks both providers. Require `--- PASS: TestActivation` alongside `--- PASS: TestRecovery` and `PASS recovery baseline=0.2.0 minimum_api=2 trust=workload`.

For the complete sequence run `e2e/kubernetes/verify local`. It runs the dedicated proof on SPIRE 1.16.1 and 1.17.0, then the shared, recovery, activation and compatibility suites, each in a fresh cluster. Check the exit status for the current run.

| Check | Required observation |
| --- | --- |
| Dedicated proof | A single HTTP pool presents two renewals during review without losing access. The original connection loses access at certificate expiry, including when the SPIRE server is offline. Recovery permits one read. |
| Shared proof | A Session Authority outage produces no dispatch. Two independently pinned Gate and service pairs race for each execution. Exactly one result reaches the origin. |
| Lost service reply | A synthetic mutual TLS test relay drops the reply after commit. Two Gate and service instances recover with fresh proof. One Grant is consumed and one provider call occurs. |
| Mixed versions | The real previous service first replays a success. After activation, stale and current services refuse the v1 path. The prior Gate cannot use the old route. |
| Service outage and narrower Scope | No dispatch while offline. Removing write access leaves one approved read usable exactly once. |
| Rollback and recovery | The old service fails on the registration check. Revoked access stays closed. The recorded write is settled once. Fresh consent and review permit one new read. The separate compatibility provider receives one approved call at each of the five stages above and a sixth after recovery. |

The recovery report counts new requests, one-time Grant consumptions and protected provider calls per step. The count of protected calls excludes the separate compatibility provider. Its counter is checked independently. The lost-reply test uses synthetic workload identities in the Go integration suite. The Kubernetes tests use real SPIRE. All results here concern local development builds. Release verification is separate.
