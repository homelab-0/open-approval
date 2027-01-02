# Make the Kill Switch persist for Runtimes with direct access

**Available in v0.4.0.** Revoking all Grants cannot stop a Runtime that can act with zero Grants. For Runtimes that opt into the new contract, extend the [existing Kill Switch](0007-runtime-registration.md) to pause new and recovered work until a Tenant admin explicitly resumes it. Preserve existing behavior on unchanged routes.

The Represented User or a Tenant admin can pause. Commit the pause, pending request cancellations, Grant revocations, invalidation of outstanding authority and shared challenges, and the audit record together. Preserve the pause across reload, restart and credential rotation. Keep unrelated Runtimes on the same Gate available.

## Consequences

Resume allows fresh evaluation. It cannot restore old work, withdrawn consent or expired authority. A rapid pause and resume must still invalidate every earlier Attempt. A [dispatch claim](0019-dispatch-and-outcomes.md) that already won the race may have caused an external effect.

Expose this control even with no Grants. Keep revoking one Grant, withdrawing consent, disabling a Runtime and operator Emergency Disable separate. Pause preserves an otherwise valid assignment. Disabling ends consent and requires administrative re-enablement and fresh pairing.
