# Keep Runtime identity independent of names and credentials

The [Runtime registration decision](https://github.com/homelab-0/open-approval/issues/70#issuecomment-7976137359) gives each Runtime an immutable identity so that routine credential rotation preserves continuity and a replacement assistant cannot inherit a previous assistant’s permissions. The first release uses declarative Policy for registration. Interactive pairing and the Runtimes page follow later.

## Consequences

An operator explicitly registers a personal Runtime for one Person or an automation Runtime with designated Reviewers. Omitting the Person from a personal registration is an error. Enrollment alone creates no Runtime.

Routine rotation allows a short overlap between credentials and preserves pending Approval Requests and active Grants. Suspected compromise requires immediate credential invalidation. Compromise, disablement, reassignment and removal all cancel pending requests and permanently revoke active Grants. Reassignment requires fresh credentials and approvals. Restoring an old Policy or returning a Runtime to its former Represented User cannot reverse revocation.

Retirement ends the registration. Reusing a name creates a new Runtime. The Audit Trail must distinguish the two identities, keep earlier Decisions attributable to their original actors and record lifecycle changes without secrets. [Identity Recovery](0006-tenant-enrollment.md) changes the verified identity of the same Person. Reassignment changes which Person a Runtime represents.

## GitOps and rollback

The [GitOps decision](https://github.com/homelab-0/open-approval/issues/77#issuecomment-7977002003) extends [ADR-0003](0003-identity-from-policy-not-idp-claims.md) and [ADR-0005](0005-integrate-through-our-own-mcp-gate.md) for v0.1.0. The [operator guide](../runtime-registration.md) covers migration and rollout. Each Tenant uses one increasing `runtime_revision` for its complete Runtime list so omissions count as changes. The Gate derives the credential ID from the matched token verifier. An outgoing credential can overlap its replacement for at most one hour.

Keep the existing `runtime_id` within its authenticated Integration across Policy, Gate configuration, the API, Invocation digests and history. A display name can change. A retired ID stays reserved. During upgrade, verify active registrations and their credentials before preserving existing work. Resolve ambiguous assignments and drain incompatible replicas before enabling protected calls.

GitOps declares desired registrations. PostgreSQL records applied revisions, credential bindings, emergency restrictions and retirements independently of Policy document versions. Accept identical reapplication at the same revision. Reject older revisions and different content at the same revision. An intentional reversal needs a newer revision. Commit lifecycle changes, cancellations, revocations and audit events together. Record the authenticated operator or verified Policy source without secrets.

Each Gate credential has its own non-secret `credential_id` outside the Invocation digest. The Gate reports the matched ID on new work. Check the current binding when opening a request, after waiting for a Decision and before replaying a successful Authorization. A replica that cannot verify eligibility must refuse the call. A retry can recover the original valid result without consuming another Grant. Revocation prevents a stored response from restoring access.

An authenticated operator command or one-off Job can block a compromised credential immediately and cancel pending requests and revoke active Grants for its Runtime. Emergency Disable also blocks new work until explicitly lifted. A restart or stale Policy cannot lift it. The Kill Switch leaves registration enabled.

An Authorization issued before revocation may already have led to dispatch. Accept late Outcomes from the authenticated Integration against the original Authorization, even after retirement. Keep unknown Outcomes blocking duplicate execution until settlement.

## Considered options

The existing service reevaluates every Grant against current Policy. This allows a Grant to apply again after a temporary Scope restriction ends. Applying the same rule to Runtime reassignment can restore an earlier Grant when a Policy change is rolled back, even though control of the assistant has changed hands. The new lifecycle keeps reversible checks for unrelated Scope restrictions and requires permanent revocation when control changes.
