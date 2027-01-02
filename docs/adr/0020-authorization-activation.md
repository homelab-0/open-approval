# Persist the minimum compatible contract at activation

**Available in v0.4.0.** A v0.3.1 Gate can speak protected v2 while still expecting every Authorization to carry a Grant. An explicit capability for both sources and the [dispatch claim](0019-dispatch-and-outcomes.md) must precede direct access.

Preserve the existing credential operations. Add separate [opt-in credential operations](../../api/credential-v2.md) and require explicit support on the [protected path](../../api/protected-v2.md#enrolled-operations). Enforce the durable minimum on running and restarted replicas, cached replies and fresh operations before any side effect. Clients cannot opt out by omitting a capability.

## Consequences

1. Back up and apply compatible migrations with the feature inactive. Preserve existing Policy hashes, registration fingerprints, revisions, Decisions and Outcomes. Demonstrate an actual rollback to v0.3.1.
2. Upgrade the service and Gates, verify reviewed work and drain incompatible replicas. Persist the minimum at explicit activation. Obtain [direct consent](0017-direct-consent.md) for personal access before enabling direct actions.
3. After activation, recover forward using compatible versions, even before the first direct call or after removing every direct rule. Pause affected Runtimes as needed. Restoring an older database is disaster recovery and requires reconciliation with the provider.

Waiting for the first direct call would make rollback safety depend on traffic. Recording activation gives operators an observable boundary.

## Migration boundary

The migrations leave the minimum unset. Installing the schema keeps v0.3.1 reviewed writers compatible. Setting `OA_POLICY_DISPATCH=true` prepares the service to handle both sources. The [operator procedure](../upgrade-recovery.md#activate-policy-dispatch) uses `runtime activate` with the reviewed registration revision. The first enrollment commits the database minimum and an audit event in the same transaction. Later enrollments affect individual Runtimes. A reviewed-only service refuses startup once the minimum is active.

The minimum applies to the database and survives restarts, rule removal and history pruning. Row security checks the process contract on each statement, including session, cached reply and protected operation lookups. As with protected Runtime registration, this requires a separate service role subject to row security. A connection setting distinguishes compatible software versions. It cannot authenticate a caller.
