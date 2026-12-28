# Let an enrolled Person use application roles from the identity provider

This revises the source of Admin and Reviewer permissions in [ADR-0003](0003-identity-from-policy-not-idp-claims.md). Enrollment and identity recovery still bind one verified issuer and subject to a stable Person. The account label can change on every sign-in without transferring ownership of Runtimes, Grants or historical Decisions.

Each Tenant chooses one role source. Existing Policies keep their current behavior. With `role_source: oidc`, only the inbox client's verified ID token supplies the two application roles. The provider maps directory-specific groups or assignments into these values. An Admin can oversee requests. A Reviewer can decide only where the action's requirements also allow it. These roles are independent. Neither can enroll a new Person.

The service stores the display label and role decisions with the session. It checks active sessions in PostgreSQL on each request so replicas agree. A new sign-in with changed permissions ends conflicting sessions. A directory edit alone is invisible until the provider issues a new token. To bound this delay, a role session lasts at most 15 minutes from issuance and ends sooner on token or session expiry. A linked channel also needs a current role session. This trades longer uninterrupted sessions and offline channel use for bounded access after role removal.

Admission checks whether enrolled people could meet the requirements even when offline. Decisions and pending vote counts require current roles. Existing Grants follow their own expiry and revocation rules. See [deployment and migration](../deployment.md#use-identity-provider-roles).
