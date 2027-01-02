# Give each Authorization exactly one source

**Available in v0.4.0.** In v0.3.1 every Authorization requires a Grant issued after human review. A routine read that Policy explicitly permits should leave a record of the call without attributing a Decision to a person.

The service chooses the source for the exact Invocation. PostgreSQL must enforce exactly one source, either a reference to a real Grant or an explicit Policy basis with matching rule IDs. A Policy-backed Authorization creates no Approval Request, Decision or Grant. Keep every existing Authorization linked to its original Grant.

## Consequences

- Extend [restrictive Policy evaluation](0002-declarative-most-restrictive-policy.md). An explicit `approval: none` rule names the Integration, Runtime, connection, literal actions and effective read or write Permission. Omit review requirements only on this explicit path. Missing or empty requirements on an ordinary allow rule remain errors.
- Require an operator declaration at the Gate. Apply Permission floors at load where possible and again for the Invocation. Unknown and destructive actions cannot qualify. A provider annotation cannot grant access.
- A deny wins. If any matching rule requires review, require a Grant satisfying all applicable Review Requirements. Refuse an otherwise unmatched action unless a scoped `review_unlisted` rule requires exact, one-time review.
- Preserve registration, identity, assignment and [personal consent](0017-direct-consent.md) checks. A pending review cannot turn into execution on reload. Require a fresh Attempt.
- Follow [transactional audit](0004-audit-append-only-hash-chained.md). Store the actual identity, Scope, Invocation digest, effective Permission, immutable Policy version and rule evidence with the Authorization. Record every success, fail admission if audit fails and show direct access as **Allowed by Policy**.

Creating automatic Grants would hide the distinction between a human Decision and a rule. A caller-selected source would also let a caller choose which restrictions to apply.

## Rule evaluation

The offline preview and prepared service use the same rule evaluation. At startup and reload the service checks that each extended rule names an [enrolled Runtime](../upgrade-recovery.md#activate-policy-dispatch). The default service rejects the extended syntax. This example assumes a registered personal Runtime.

```yaml
rules:
  - id: read-contact
    match:
      integration: tools
      runtime: case-assistant
      connection: sandbox
      action: fakecrm.contacts.read
      permission: read
    approval: none
  - id: review-new-tools
    match:
      integration: tools
      runtime: case-assistant
      connection: sandbox
    approval: review_unlisted
    requirements: [[represented_user]]
```

Both forms require a unique ID within the Tenant. A direct rule can list several literal actions at one effective Permission. It cannot include Grant settings or `requirements`, even when empty. Existing review and deny rules may keep their IDs absent. The preview returns all applicable explicit IDs in sorted order.

With an operator declaration of `read`, the first rule matches the contact read. A new eligible sibling such as `fakecrm.contacts.list` needs one exact, single-use Grant. The fallback applies when no literal action rule matches the current call and its evidence. A wildcard review still adds its requirements. It cannot make the sibling eligible for a named Grant or a service lease. Without a scoped fallback, the existing wildcard behavior remains in force.

The preview checks registration and Workload Binding limits. It cannot establish live identity, consent, Delegation or the absence of an active denial. A direct match alone never authorizes dispatch.

## Stored evidence

Each Authorization has one source. The database keeps `grant_id` for a reviewed call. A Policy-backed call has no Grant reference and must name a nonempty set of direct rule IDs included in its matches. The service evaluates the rules. PostgreSQL checks the shape and ownership of the resulting evidence.

New reviewed calls snapshot the actual Invocation, account, identity, registration revision and Policy version. A lease issued for a contact update under one Policy can cover a contact read under a later Policy. The historical record must show the read and the later version. An empty match list means the applicable reviewed rules had no IDs. A null list means the original writer recorded no such evidence.

Migration labels earlier rows as Grant-backed and preserves their foreign keys and Outcomes. It leaves unavailable fields unknown. Current registration and the Grant's original request cannot establish those facts retroactively. Both released protocols carry a Permission without a separate declaration source. New records from those protocols mark the source as `legacy`, which cannot qualify for direct access. Outcome reporting, settlement and replay blocking can still change state without editing the evidence.
