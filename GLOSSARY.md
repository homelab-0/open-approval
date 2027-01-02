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
Open Approval's **Integration** in front of privileged MCP servers. It identifies the **Runtime** and forwards a tool call only when an **Authorization** covers it.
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
The record binding a **Runtime** to an **Integration**, the evidence accepted for that **Runtime** and any **Represented User**. A retired registration’s ID remains reserved even if a new **Runtime** takes the same display name.
_Avoid_: Enrollment, login

**Assignment Revision**:
The version of a particular **Runtime**’s assignment to a **Represented User**. Routine credential renewal preserves it, while reassignment creates a new revision even if a former assignment is restored.
_Avoid_: Policy version, credential version

**Trust Level**:
The minimum evidence **Policy** requires to admit an **Invocation** or use a **Grant**. A **Runtime** cannot lower this requirement.
_Avoid_: Risk score, permission level

**Workload Identity**:
The verified identity of the software presenting a call. A shared **Tool Gateway** has its own identity even when it serves many **Runtimes**.
_Avoid_: Runtime ID, human identity

**Workload Binding**:
An administrator-authorized association between an exact **Workload Identity** and one dedicated **Runtime** within a **Tenant** and **Integration**. Equivalent replicas can share this authority across credential renewals.
_Avoid_: Certificate, Delegation

**Delegation Request**:
A proposal for a specific **Person** to let a particular **Runtime** request actions within a stated **Scope**, mode and duration. The proposed **Represented User** can accept or decline it.
_Avoid_: Approval Request, Enrollment Request

**Pairing**:
The process of confirming a personal **Runtime** assignment through administrative authorization and the intended **Represented User**’s consent.
_Avoid_: Sign-in, tool approval

**Delegation**:
Authority a **Represented User** gives a particular personal **Runtime** to request actions within an administratively permitted **Scope**. It cannot pass to another **Runtime** and confers no **Grant**, **Reviewer** rights or **Direct Consent**.
_Avoid_: Approval, assignment of a role

**Direct Consent**:
Under the [proposed direct access model](docs/adr/0017-direct-consent.md), a **Represented User**’s separate, time-limited agreement that a particular personal **Runtime** may execute specified actions at stated **Permission** levels without review where **Policy** allows.
_Avoid_: Blanket approval, **Grant**, pairing

**Originating Session**:
The authenticated session in which a **Person** uses a **Runtime** to initiate an **Invocation**. Two sessions of the same **Person** using the same **Runtime** remain distinct.
_Avoid_: Inbox session, tool connection, conversation

**Session Authority**:
The trusted component that identifies the **Person** in an **Originating Session** and establishes whether that session is still active, independently of tool connection selection.
_Avoid_: Connection selector, identity provider

**Interactive Delegation**:
A **Delegation** tied to one **Originating Session** and a particular **Runtime**. It ends with that session.
_Avoid_: Login, session alone

**Standing Delegation**:
A separately accepted, time-limited **Delegation** allowing a personal **Runtime** to request actions even while its **Represented User** is offline. Renewal requires fresh consent.
_Avoid_: Reusable Grant, automation Runtime

**Requester**:
The **Runtime** that raised an **Approval Request**, even when a shared **Tool Gateway** forwarded the call.
_Avoid_: Caller, initiator

**Represented User**:
The **Person** a **Runtime** acts for, resolved by the service from **Policy** and never asserted by the **Integration**. A **Person** can have several **Runtimes**, each with its own **Grants**.
_Avoid_: Owner, principal, user (alone)

**Reviewer**:
A **Person** whom the current **Policy** makes eligible to record a **Decision** on an **Approval Request**; the **Represented User** is one only where the **Policy** names them as such.
_Avoid_: Approver, steward, admin

### Permission lifecycle

**Scope**:
The boundary on what a **Runtime** may request or perform within one **Tenant**, **Integration**, provider connection and account. It specifies the actions, resources where applicable and **Permission** limits, which may be broader for a **Grant** than for the original **Invocation**.
_Avoid_: Permission set, access

**Permission**:
How much an action may change provider state: read, write or destructive, in rising order; a **Grant** covers actions at or below its ceiling.
_Avoid_: Operation type, risk level, access level

**Invocation**:
The one concrete call an **Integration** is about to dispatch: its **Runtime**, provider connection, action, resource, effective **Permission** and a digest of its input.
_Avoid_: Call, request, execution

**Attempt**:
One presentation of an **Invocation** with evidence of the **Runtime**’s authority. After a **Decision**, the same **Invocation** can return in a fresh **Attempt**.
_Avoid_: Approval Request, Authorization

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
The control a **Runtime**’s **Represented User** or a **Tenant** admin can use to revoke all its active **Grants**. Under the [proposed pause](docs/adr/0018-runtime-pause.md), an opted-in **Runtime** also stays paused until an admin resumes it, even if it held no **Grants**.
_Avoid_: Panic button, emergency stop

**Emergency Disable**:
An operator’s immediate suspension of a **Runtime** that also cancels its pending **Approval Requests** and revokes its active **Grants**. The suspension lasts until explicitly lifted.
_Avoid_: Kill Switch, retirement

**Authorization**:
An **Integration**’s confirmation immediately before dispatch that the **Runtime** still has authority for one exact **Invocation**. Reviewed access requires a covering **Grant** and consumes it on success if it is one-time.
_Avoid_: Execution check, verify, redeem

**Policy-backed Authorization**:
The [proposed form of **Authorization**](docs/adr/0016-policy-backed-authorization.md) for an **Invocation** explicitly allowed by **Policy** without an **Approval Request**, **Decision** or **Grant**.
_Avoid_: Automatic approval, automatic **Grant**

**Outcome**:
The execution state of a write or destructive **Invocation** tied to its **Authorization**, either executed, not executed or unknown. Missing evidence after possible dispatch leaves the **Outcome** unknown and blocks an identical **Invocation** by that **Runtime** until a definitive report or settlement by an eligible **Represented User**, **Reviewer** or admin.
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
