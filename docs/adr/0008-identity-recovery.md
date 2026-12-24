# Require explicit operator authorization to replace a Person’s sign-in identity

The [Identity Recovery decision](https://github.com/homelab-0/open-approval/issues/76#issuecomment-7976857489) extends [ADR-0003](0003-identity-from-policy-not-idp-claims.md) for v0.1.0. A Person keeps an immutable ID within one Tenant. Policy controls membership and privileges, while PostgreSQL records authorized identity bindings and their history. The [operator guide](../identity-recovery.md) describes the implemented command, upgrade and retry procedure.

## Operator procedure

1. Verify the replacement inbox issuer and subject from a fresh OIDC sign-in. Establish continuity through the trusted original account, identity-provider administration or an independently established channel. Use evidence independent of a suspected compromise. Verify any different chat subject separately. A matching name or email alone proves nothing about continuity.
2. Authorize a single change through an operator command or one-off Kubernetes Job. Bind it to the Tenant, Person, current binding and revision, exact replacement and compromise option. Record the authenticated operator, reason, change reference and result in the Audit Trail. Keep subjects, credentials and identity evidence out of audit events and logs. One operator suffices. GitOps review can require additional people.
3. Persist and audit suspension before applying the replacement. Block both identities, Discord actions and new requests and Authorizations for the Person’s Runtimes across replicas. Invalidate old sessions and mappings in the external chat backend and verify the replacement mapping before restoring traffic.
4. Once the approved Policy matches, commit the new binding, cleanup, completion and audit events together. Invalidate service sessions and pending links, revoke Discord associations, cancel pending Approval Requests and permanently revoke active Grants for every Runtime representing that Person. Keep their registrations. Require fresh authentication, linking and approvals. Apply current Policy to admin and Reviewer eligibility.

An unauthorized edit cannot begin recovery. Keep the last authorized binding where verifiable and deny affected access otherwise. After suspension, an interruption leaves the Person suspended. Inspect status and resume the same operation. A completed retry does nothing. A stale replica, Policy rollback or restart cannot restore the old binding or access.

## Decisions and in-flight work

If Alice approved Bob’s request before her recovery, her Decision remains attributable to her. It can still count under current Policy and she cannot decide twice. Routine recovery preserves Bob’s Grant. For suspected compromise the operator can also cancel pending requests carrying Alice’s approvals and revoke active Grants derived from them. Preserve the original Decisions in both cases.

An existing Authorization may already have led to dispatch. Accept late Outcomes and keep unknown Outcomes blocking duplicate execution. Recovery gives no permission to repeat an Invocation. [ADR-0005](0005-integrate-through-our-own-mcp-gate.md) still governs dispatch.

## Upgrade and rollback

Initialize a fresh installation from trusted initial Policy. Upgrade existing memberships from verified active Policy with the effective issuer, including the deployment default. A document’s version records when it was first seen. Restoring an earlier document reuses its version, so the largest version cannot identify the active Policy. Resolve ambiguous bindings before granting affected access.

Keep binding history and consumed operations independently of Policy versions. Reject attempts to move a binding to another Person or Tenant, including by removal and re-addition. A different human needs a separate Person and, where appropriate, [Runtime reassignment](0007-runtime-registration.md).
