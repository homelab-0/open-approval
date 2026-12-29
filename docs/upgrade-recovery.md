# Upgrade and recover a protected installation

Use this procedure when moving a credential Integration to workload identity or recovering from a failed rollout. Activation records a permanent minimum for that Integration in PostgreSQL. A Helm rollback can restore an older chart and binary while the database still requires workload trust and API v2. Plan to **roll forward** if the previous binary cannot enforce the stored minimum.

## Before activation

1. Record the release name, namespace, Helm revision, known-good chart package checksum, image digest, Policy revision and assignment revisions. Preserve the corresponding configuration and Secret versions in the operator's secure store. Back up the database and check the restore procedure. A restore from before a withdrawal can lose the revocation.
2. Rehearse with the [disposable verification suite](#reproduce-the-rehearsal). Keep compatibility traffic on its own Integration, Runtime credentials, Gate, provider credentials and routes. Remove alternate access to the protected provider. Keep provider network controls in place independently of chart resources that a rollback could remove.
3. Pause new requests, reconcile outstanding writes and stop dispatch on the affected routes. Keep the original Gate able to report late Outcomes. Drain incompatible replicas and withdraw their access to the database and providers before activation. The test intentionally retains isolated v1 controls to exercise this failure case.
4. Use separate migration and service roles. The service must be a non-owner subject to row security. Never supply version markers on behalf of a binary. Upgrade the service before directing Gates to it.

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

## If a rollout fails

Keep affected traffic closed. Check the rollout and the actual running images, including terminating Pods. These commands use the example release `approval` in `approvals`.

```sh
helm history approval -n approvals
kubectl -n approvals get deployments
kubectl -n approvals get pods -l app.kubernetes.io/instance=approval \
  -o 'custom-columns=NAME:.metadata.name,READY:.status.containerStatuses[*].ready,IMAGE:.status.containerStatuses[*].imageID'
kubectl -n approvals get endpointslices
```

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
- A previous release is suitable for rollback only if it supports the schema and all stored requirements, including Delegation, session and shared-gateway checks. Drain incompatible processes before switching revisions. For a compatible revision, use `helm rollback approval "$COMPATIBLE_REVISION" -n approvals --wait` and repeat every check below.
- If an incompatible rollback already happened, keep routes isolated. In the v0.2.0 rehearsal Helm reports the rollback deployed and the credential Gate becomes Ready. The old service fails startup because row security denies its registration update. Treat this as an outage. A storage error, an unavailable endpoint or a generic denial alone cannot prove that the minimum held.

## Roll forward and verify

1. Restore the approved configuration for the current revision. Pin a compatible chart and image. For example, run `helm upgrade approval "$CHART_PACKAGE" -n approvals -f "$RECOVERY_VALUES" --wait` when all routes can become Ready. For a withdrawn assignment, stage the service with the protected Gate in [identity-only mode](workload-identity.md) and leave traffic closed while arranging new consent. Expect workload readiness to remain unavailable until the route is usable.
2. Confirm migration success, running digests, the stored minimums and the absence of stale serving replicas. Check the private `/readyz/identity` and `/readyz/workload` endpoints on each service and Gate. The general health endpoint alone cannot establish workload readiness.
3. Inspect [Agents, Inbox and Activity](identity-evidence.md). Confirm revoked Grants remain revoked and old requests, cached successes and credentials cannot be reused. Compare actual provider records with outstanding unknown writes. Only settle a write once the provider establishes whether it ran. Revocation leaves this investigation possible.
4. Update Gate routes to match narrower consent. If consent ended, require a new proposal, personal acceptance and a new review. Check an approved exact read once, then verify its duplicate has no effect. Verify an explicitly separate compatibility route independently before opening it.

## Interrupted operations

- While evidence is valid, a routine certificate renewal can preserve a pending request. An expired connection must be replaced. During a SPIRE outage, expect the Gate to lose readiness as cached evidence expires. An unavailable Session Authority blocks interactive use even when the workload certificate remains valid.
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
```

For the complete sequence run `e2e/kubernetes/verify local`. It runs the dedicated proof on SPIRE 1.16.1 and 1.17.0, then the shared, recovery and compatibility suites, each in a fresh cluster. Check the exit status for the current run. Require `--- PASS: TestRecovery` and `PASS recovery baseline=0.2.0 minimum_api=2 trust=workload`.

| Check | Required observation |
| --- | --- |
| Dedicated proof | A single HTTP pool presents two renewals during review without losing access. Expiry on the original connection and a SPIRE outage block access. Recovery permits one read. |
| Shared proof | A Session Authority outage produces no dispatch. Two independently pinned Gate and service pairs race for each execution. Exactly one result reaches the origin. |
| Lost service reply | A synthetic mutual TLS test relay drops the reply after commit. Two Gate and service instances recover with fresh proof. One Grant is consumed and one provider call occurs. |
| Mixed versions | The real previous service first replays a success. After activation, stale and current services refuse the v1 path. The prior Gate cannot use the old route. |
| Service outage and narrower Scope | No dispatch while offline. Removing write access leaves one approved read usable exactly once. |
| Rollback and recovery | The old service fails on the registration check. Revoked access stays closed. The recorded write is settled once. Fresh consent and review permit one new read. The separate compatibility provider receives one approved call at each of the five stages above and a sixth after recovery. |

The recovery report counts new requests, one-time Grant consumptions and protected provider calls per step. The count of protected calls excludes the separate compatibility provider. Its counter is checked independently. The lost-reply test uses synthetic workload identities in the Go integration suite. The Kubernetes tests use real SPIRE. All results here concern local development builds. Release verification is separate.
