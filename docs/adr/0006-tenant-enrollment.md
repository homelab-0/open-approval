# Separate Tenant enrollment from Policy privileges

The [v0.1.0 release decision](https://github.com/homelab-0/open-approval/issues/71#issuecomment-7976446854) keeps enrollment manual through declarative Policy. Operators provision the first admin through Policy and retain existing memberships on upgrade. Identity Recovery requires an explicit operator procedure in this release.

The [longer-term design](https://github.com/homelab-0/open-approval/issues/69#issuecomment-7976033718) adds two modes so a Tenant can admit people without a Policy edit for each new identity. When interactive enrollment ships, admin review of Enrollment Requests becomes the default. Operators can retain manual enrollment or explicitly enable automatic admission through the configured identity provider.

## Consequences

The additional modes will revise only the membership rule in [ADR-0003](0003-identity-from-policy-not-idp-claims.md). Enrollment gives a Person a personal inbox. Policy still controls admin eligibility, Reviewer Groups and approval rules. The future admin-only People page will handle enrollment, identity associations, suspension and recovery. GitOps deployments will be able to disable interactive identity administration.

The inbox identifies a Person by verified issuer and subject. If chat and inbox receive different subjects, associating them requires verified evidence or administrator confirmation. Matching email addresses or usernames alone cannot establish the association.

A Policy handle can outlive an identity-provider account. Changing the verified identity under that handle could give the replacement account access to earlier requests and linked channels. [ADR-0008](0008-identity-recovery.md) defines how an operator verifies and authorizes Identity Recovery for the same Person.

## Considered options

The existing Policy-only approach keeps every membership change in version control. It remains available for manual enrollment. Making automatic admission the default would let any identity accepted by the configured provider join without a Tenant admin reviewing it.
