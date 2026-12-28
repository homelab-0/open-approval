# open-approval

A standalone, self-hostable service where people decide whether an AI agent may perform a privileged action on their behalf. Any client (a tool gateway, an agent harness, a CI job) asks it for permission; the people it represents answer.

## Language

### Parties

**Tenant**:
The isolation boundary for people, **Integrations**, **Runtimes** and policy; for the first deployment, one household.
_Avoid_: Organization, workspace, account

**Integration**:
An authenticated service client that asks for and checks permission on behalf of its **Runtimes**, such as a tool gateway, an agent harness or a CI job.
_Avoid_: Client app, connector, plugin

**Tool Gateway**:
Software that dispatches agents' tool calls to providers, such as Open Connector. It either calls the Integration API itself, as an **Integration**, or reaches privileged MCP servers through the **MCP Gate**, unmodified.
_Avoid_: Gateway (alone), proxy, the approval gateway

**MCP Gate**:
open-approval's own **Integration** in front of privileged MCP servers: it lets a tool call through to a server only once an **Authorization** covers it, and knows each **Runtime** by its gate token.
_Avoid_: Proxy, relay, wrapper, approval gateway

**Person**:
A human known to one **Tenant** who signs in with a verified identity-provider issuer and subject. The same **Person** continues through **Identity Recovery**.
_Avoid_: User account, member, login

**Enrollment Request**:
A request for a **Tenant** admin to admit someone with a verified identity as a **Person**. Admission gives access to a personal inbox and confers no **Reviewer** or admin rights on its own.
_Avoid_: Approval Request, invitation

**Identity Recovery**:
The authorized replacement of a **Person**’s sign-in identity after verifying that it belongs to the same human. Recovery cancels pending **Approval Requests** and revokes active **Grants** for that **Person**’s **Runtimes** while preserving historical **Decisions**.
_Avoid_: Handle change, re-enrollment

**Runtime**:
One agent backend identity within an **Integration**, independent of its display name and the credentials used to authenticate it. A personal **Runtime** acts for exactly one **Person** at a time, while an automation **Runtime** acts for nobody and requires explicitly designated **Reviewers**.
_Avoid_: Agent, bot, session

**Runtime Registration**:
The association of a **Runtime** with an **Integration**, its accepted credentials and, for a personal **Runtime**, a **Represented User**. A retired registration’s ID remains reserved even if a new **Runtime** takes the same display name.
_Avoid_: Enrollment, login

**Requester**:
The **Runtime** that raised an **Approval Request**.
_Avoid_: Caller, initiator

**Represented User**:
The **Person** a **Runtime** acts for, resolved by the service from **Policy** and never asserted by the **Integration**. A **Person** can have several **Runtimes**, each with its own **Grants**.
_Avoid_: Owner, principal, user (alone)

**Reviewer**:
A **Person** whom the current **Policy** makes eligible to record a **Decision** on an **Approval Request**; the **Represented User** is one only where the **Policy** names them as such.
_Avoid_: Approver, steward, admin

### Permission lifecycle

**Scope**:
What an **Approval Request** or **Grant** covers: a fixed **Tenant**, **Integration**, **Runtime** and provider connection, plus an action and resource that a **Grant** may widen to a pattern, and a ceiling **Permission**.
_Avoid_: Permission set, access

**Permission**:
How much an action may change provider state: read, write or destructive, in rising order; a **Grant** covers actions at or below its ceiling.
_Avoid_: Operation type, risk level, access level

**Invocation**:
The one concrete call an **Integration** is about to dispatch: its **Runtime**, provider connection, action, resource, effective **Permission** and a digest of its input.
_Avoid_: Call, request, execution

**Approval Request**:
An **Integration**'s ask, for one **Requester** and one **Scope**, that awaits an approving **Decision** for each of its **Review Requirements**, or one denial.
_Avoid_: Approval, ticket, prompt

**Decision**:
A **Reviewer**'s approve or deny of one **Approval Request**; immutable once recorded.
_Avoid_: Vote, response, approval

**Grant**:
Permission from an approving **Decision**, either **one-time** (spent by exactly one **Authorization**) or **reusable** until expiry or revocation. A **Grant** can temporarily cease to cover an **Invocation** when the provider account, effective **Permission** or **Policy** changes, but revocation is permanent.
_Avoid_: Lease, receipt, token, approval

**Revocation**:
The permanent withdrawal of a **Grant**. Disabling, reassigning or removing a **Runtime**, or suspecting credential compromise, revokes its active **Grants** and cancels its pending **Approval Requests**.
_Avoid_: Expiry, pause

**Exact-Action Grant**:
A **Grant** additionally bound to the input digest of exactly one **Invocation**.
_Avoid_: Pinned grant, argument-bound approval

**Kill Switch**:
A **Runtime**'s "Revoke all": it revokes every active **Grant** of that **Runtime** at once. Its **Represented User** can use it on their own **Runtimes**; an admin on any.
_Avoid_: Panic button, emergency stop

**Emergency Disable**:
An operator’s immediate suspension of a **Runtime** that also cancels its pending **Approval Requests** and revokes its active **Grants**. The suspension lasts until explicitly lifted.
_Avoid_: Kill Switch, retirement

**Authorization**:
An **Integration**'s check, immediately before dispatch, that a valid **Grant** covers the action; it consumes a one-time **Grant**.
_Avoid_: Execution check, verify, redeem

**Outcome**:
What an **Integration** reports happened after an **Authorization** for a write or destructive **Invocation**: executed, not executed, or unknown. With no report in time it is unknown. While an unknown **Outcome** is unsettled, the same **Invocation** from the same **Runtime** is refused; a late definitive report, or the **Represented User**, an eligible **Reviewer** or an admin, settles it.
_Avoid_: Result, status, disposition

### Policy

**Policy**:
A **Tenant**'s versioned, declarative rules for the source of Admin and Reviewer permissions, **Reviewer Groups**, **Integrations**, **Runtimes** and manual enrollment. **Policy** determines which **Scopes** may be requested, who reviews them and the widest **Grant** each may receive.
_Avoid_: Tenant configuration, rules engine, config, ACL

**Review Requirement**:
One approval a **Policy** demands of an **Approval Request**, satisfiable by any one **Reviewer** from a set of eligible **Persons**; each requirement needs a different **Reviewer**.
_Avoid_: Approval step, quorum, threshold

**Reviewer Group**:
A named set of **Persons** that a **Review Requirement** can reference. **Policy** defines the sets. With OIDC roles enabled, the reserved `reviewers` group represents current Reviewer role holders, and every review also requires that role.
_Avoid_: Role, team, IdP group

**Deny Rule**:
A **Policy** rule that refuses every **Invocation** it matches, whatever other rules allow.
_Avoid_: Block rule, blacklist

### Reaching people

**Channel**:
An external messaging surface, such as Discord or Telegram, where **Approval Requests** are announced to **Reviewers** and where a **Reviewer** with a **Linked Account** may record a **Decision**.
_Avoid_: Notifier, integration (for this meaning), webhook

**Linked Account**:
A **Channel** identity bound to exactly one **Person**, so a **Decision** made in that **Channel** is attributed to that **Person**.
_Avoid_: Discord user, chat handle

### The record

**Audit Trail**:
A **Tenant**'s append-only, hash-chained record of every change, written in the same transaction as the change; log lines and the stdout copy are copies of it, never it.
_Avoid_: Audit log, history table, event log

**Anchor**:
A **Tenant**'s chain head written to the service log every hour, so `audit verify --anchors` can tell when the event it names, or any before it, was deleted or changed.
_Avoid_: Snapshot, chain checkpoint

**Checkpoint**:
The `retention.pruned` event a retention prune appends, naming the last event it deletes, so the **Audit Trail** verifies from its new start.
_Avoid_: Tombstone, marker

"Approval" is the informal umbrella word for this whole flow and never names a stored thing.
