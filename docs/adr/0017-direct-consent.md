# Obtain separate consent to execute personal actions without review

**Available in v0.4.0.** A Person who lets a Runtime request an action can reasonably expect a later review. A Policy edit alone must never turn that agreement into permission to act without review.

For a personal Runtime, require fresh, time-limited consent to the exact action and effective Permission within the current administrative assignment. Show the Represented User what the Runtime may request and, separately, which of those actions it may execute under [direct Policy rules](0016-policy-backed-authorization.md). The Person can withdraw individual direct actions while retaining the ability to request review where Policy permits it.

## Consequences

Keep [Runtime Registration](0007-runtime-registration.md) and applicable identity checks on every call. Interactive use requires the verified Originating Session. Offline work requires separately accepted Standing Delegation. Show credential-only trust accurately and enforce equivalent personal consent on that path. A protected route cannot fall back to a credential.

An automation Runtime represents nobody. Its direct actions require explicit administrative Policy. No Runtime gains Reviewer rights through consent, and an expansion or reassignment requires fresh personal authority where applicable.
