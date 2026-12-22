# [When can two OIDC clients identify the same Person?](https://github.com/homelab-0/open-approval/issues/66)

Chat and the inbox can recognize the same provider account when each independently validates its own ID token and the two case-sensitive `(iss, sub)` pairs match exactly. A token addressed only to chat cannot sign anyone into the inbox. The pair identifies an account. A shared account cannot distinguish two humans. [OpenID Connect Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken), [§3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) and [§5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability).

## What to check at registration

For one account at `https://id.example`, these are possible results under [Core §§8–8.1](https://openid.net/specs/openid-connect-core-1_0.html#SubjectIDTypes).

| Subject configuration | Chat `sub` | Inbox `sub` | Inference |
| --- | --- | --- | --- |
| Both public | `u7` | `u7` | Same account |
| Both pairwise, same sector | `s4` | `s4` | Same account |
| Both pairwise, different sectors | `c2` | `i9` | Neither client can derive the other subject |

Discovery advertises supported types. Check each registration's actual `subject_type` and test both sign-ins. Mixed types give no guarantee of equality. For pairwise subjects, the sector defaults to the registered redirect URI's host. A validated `sector_identifier_uri` lets commonly administered clients share its host as their sector, including across redirect domains. Multiple redirect hosts for one pairwise client require that URI. [Core §8.1](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg) and [Registration §5](https://openid.net/specs/openid-connect-registration-1_0.html#SectorIdentifierValidation).

## Onboarding and changes

- **Sign-in.** The [inbox callback](../../internal/inbox/session.go#L214-L317) consumes a pending login once, checks state, redeems the code with PKCE and checks the nonce. [go-oidc v3.22.0](https://github.com/coreos/go-oidc/blob/v3.22.0/oidc/verify.go#L195-L341) verifies signature, issuer, expiry and inclusion of the inbox client ID in `aud`. That audience check alone does not validate `azp` or additional audiences.
- **Enrollment.** A wrong issuer fails sign-in. An unknown verified pair gets HTTP 403, no session and a [page showing both values](../../internal/app/inbox_test.go#L115-L156). Use the inbox pair for [Policy's unique lookup across Tenants](../../internal/policy/policy.go#L653-L711). Confirm the intended Person privately before enrolling them. A copied pair alone proves no control.
- **Linking.** Different issuers or subjects leave the relationship unresolved, even with matching verified email or username ([Core §5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)). Require independent evidence, such as operator-observed sign-ins to both accounts or an authoritative provider mapping. Existing [Linked Accounts](../../internal/inbox/linking.go#L20-L45) bind Channel identities. They do not translate OIDC subjects.
- **Recovery.** After an issuer or sector change, reverify before updating Policy. An omitted [Policy issuer](../../internal/policy/policy.go#L670-L677) inherits the deployment issuer, so check for reused subjects before switching providers. [Sessions](../../internal/inbox/session.go#L403-L419) end on lookup if the old pair disappears. Review outstanding Grants before reusing a handle. The [Grant check](../../internal/approval/approval.go#L384-L404) compares the Represented User's handle, so replacing only the OIDC pair leaves that check unchanged.

## Authorization

The [MCP Gate](../adr/0005-integrate-through-our-own-mcp-gate.md) identifies the Requester by its Runtime token. A shared chat backend must preserve separate Runtime credentials through the Tool Gateway. [Policy](../adr/0003-identity-from-policy-not-idp-claims.md) supplies the Represented User and eligible Reviewers. [Visibility](../../internal/policy/policy.go#L433-L440) as an admin or Represented User alone confers no right to [decide](../../internal/policy/policy.go#L339-L355). OIDC sign-in cannot register a Runtime or grant those rights.
