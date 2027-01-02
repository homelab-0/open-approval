# Bind dispatch and write settlement to the Authorization

**Available in v0.4.0.** A lost reply can leave a Gate uncertain whether a write ran. Both [sources of Authorization](0016-policy-backed-authorization.md) need the same dispatch and Outcome guarantees, including when the Runtime is later paused or retired.

Bind a logical operation to the exact Invocation and authority. Recovering its Authorization cannot confer a second right to send. Immediately before dispatch, recheck authority and serialize a single claim against revocation and [pause](0018-runtime-pause.md). Limit the claim to 30 seconds or the remaining authority lifetime, whichever is shorter.

## Consequences

- If the claim never succeeds, close an expired or cancelled write as not executed. A successful claim permits one send but cannot prove execution. On the new contract start the default five-minute reporting period at claim time. Missing evidence then leaves the Outcome unknown.
- Block identical in-flight or unresolved writes across both sources and different operation keys. Never send again automatically after an ambiguous claim or provider response. Withhold results when current access fails and explain when a call may already have run.
- Accept late Outcomes against the original Authorization. Use its historical Scope and current entitlement for settlement by the still-eligible Represented User, an eligible Reviewer or a Tenant admin. Direct automation without an eligible Reviewer requires an admin.
- Preserve unresolved writes and replay protection independently of operational retention. Keep finalized direct records for 90 days and the Audit Trail for 400 days by default.
