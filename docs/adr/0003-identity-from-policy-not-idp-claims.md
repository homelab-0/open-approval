# Membership, admins and Reviewers come from Policy, and Integrations assert their Runtimes

A Person's Tenant membership, admin role and Reviewer groups come only from the Tenant's Policy, which names them by verified issuer and subject. IdP group or role claims are ignored for authorization. An IdP claim is only as fresh as the login that carried it, so a person removed from a group could keep approving until their session ended. A Policy edit takes effect at the next request. Household identity providers are also often thin on group management.

Integrations authenticate with a bearer token whose hash is in Policy. Each Integration asserts which of its Runtimes made a call. The service accepts only Runtimes registered to that Integration in Policy, and resolves the Represented User itself. So a compromised Tool Gateway can act only as its own registered Runtimes. It can never invent a Person or reach another Integration's Runtimes. Whoever can write a Tenant's Policy file is therefore that Tenant's root of trust.

## Considered Options

- **IdP claims for membership, admin and groups**: central management, but stale for the length of a session, and every deployment would need claim mapping.
- **Verifying the Runtime's own credential in the service** (forwarded from the gateway): needs a verifier for each gateway's token format, and puts gateway secrets in the service.
- **mTLS, OAuth2 client credentials or Kubernetes service-account tokens for Integrations**: each adds a CA, an IdP dependency or a platform dependency to the simplest deployment. Any of them can be added later behind the same "credential → Integration" step.
