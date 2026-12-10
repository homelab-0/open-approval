# Prior art: agent-approval and access-request systems

Research for [#6](https://github.com/homelab-0/open-approval/issues/6). Terms follow [`GLOSSARY.md`](../../GLOSSARY.md) (Approval Request, Decision, Grant, Exact-Action Grant, Authorization, Scope, Reviewer). Sources were read on 2026-12-09. Links into source repositories are pinned to a tag or commit where line numbers matter.

## Answer

No single system covers all three of open-approval's patterns (time-boxed access lease, fixed named operation, exact per-call approval). The useful parts are spread across several systems:

- **Teleport Access Requests** are the most mature model for leases. They offer role and resource requests, review thresholds with filter predicates, a hard self-review ban in code, separate TTLs for a pending request and for the access it grants, a lock that kills live access, and a typed audit event for each lifecycle step. Copy the review and threshold model, and snapshot policy onto the request when it is created.
- **The draft OpenID AuthZEN Access Request and Approval Profile (ARAP)**, and **MCP SEP-2848 / SEP-2643** (out-of-band approval layered on "actionable denials"), are the closest prior art for exact per-call approval. Their key rule: approval is not access. The enforcement point re-evaluates policy at dispatch, against a binding to the exact invocation. Execution is claimed once. An outcome that is not known is reported, not retried. open-approval's Authorization step and Exact-Action Grant already have this shape. These drafts give it vocabulary, failure states and test cases.
- **MCP elicitation** (2026-07-28) shows what a decision must not be. An in-client `accept` proves only that the client sent a message, not that a human approved ([issue #3589](https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3589)). URL-mode elicitation's rules (no pre-authenticated URLs, and the user who opens the link must be the user who was asked) match open-approval's "a link opens the authenticated page and never approves" requirement.
- **HumanLayer**, **LangChain**, the **OpenAI Agents SDK** and **Preloop** show the agent-side experience: a denial goes back to the model as feedback, the run parks or resumes, and approvals reach chat Channels. They also show the failure modes to avoid. Approval is enforced in the agent's own process. "Always approve" decisions ignore arguments. A timeout can be set to approve. A bearer token in a link lets someone decide without signing in. Fail-open switches exist.
- **For Reviewer policy, Cedar fits better than OPA.** It is default-deny, forbid overrides permit, it is analyzable, and the decision says which policies determined it. A maintained Go implementation exists. OPA is more general, but its decisions are arbitrary JSON and the policy language is harder to reason about. OPA's decision-log masking is still worth copying.

## What was compared

For each system, these dimensions: request and Grant lifecycle, Reviewer policy (self-approval, thresholds, separation of duties), one-time or reusable Grants, binding to an exact action, revocation, audit, and what the waiting client experiences.

| System | Lifecycle | Reviewer policy | One-time / reusable | Exact-action binding | Revocation | Audit | Waiting client |
|---|---|---|---|---|---|---|---|
| HumanLayer SDK | create, poll, approve/deny + comment | per-Channel allow-list of responders | per call, not stored as a Grant | none; the gate runs in-process | none | dashboard by run/call ID | blocks, polls every 3 s |
| LangChain HITL | interrupt, then resume with decision | none built in | per call | per interrupt; reviewer may edit args | n/a | checkpointer state | run pauses; resumed by thread ID |
| OpenAI Agents SDK | interruption, then approve/reject, then resume | none built in | per call, or sticky per tool | call ID; sticky ignores args | n/a | serialized RunState | run pauses; state serializable |
| Teleport | PENDING to APPROVED/DENIED/PROMOTED, expiry | roles + `where`, thresholds with filters, no self-review | lease for a duration | resource IDs, not invocations | lock by request ID, drop | `access_request.*` events | `tsh` blocks, then certs reissued |
| MCP elicitation | in-band accept/decline/cancel | none (client's user) | per prompt | none; `accept` is not proof of a human | n/a | n/a | MRTR retry with `requestState` |
| MCP SEP-2848 (draft) | denial, task, approval, re-evaluate, claim once | pluggable backend | per task | effective args + targets + revisions | via policy re-check | disposition per task | Tasks extension, polled |
| AuthZEN ARAP (draft) | requestable denial, task, approved, re-evaluate | backend MUST check self-approval and SoD | `approved_until`; exact match by default | structural match on subject/resource/action/context | PDP checks revoked/superseded | MUST reconstruct request to result | poll with backoff, or callbacks |
| Vault control groups | wrapped response, authorizations, unwrap | identity-group factors with counts | single-use wrapping token | the request path | token TTL | n/a on page | holds token; unwraps later |
| Google Cloud PAM | entitlement, grant, approve, active, end/revoke | named approvers, up to 2 levels × 5, no self-approval | time-boxed grant | roles, not invocations | revoke, withdraw, end early | Cloud Audit Logs | email notifications |
| Preloop | create and notify, wait or park | approver users/teams, count | per call, plus bypasses | tool args stored | expire endpoint | event timeline | blocks, or parks for long windows |

## 1. HumanLayer and similar human-in-the-loop SDKs

### HumanLayer

HumanLayer's original API and SDK let agents "contact humans for help, feedback, and approvals" ([README, v0.7.9](https://github.com/humanlayer/humanlayer/blob/v0.7.9/README.md)). The repository's final legacy tag says "the code here is pretty much all deprecated" ([README, legacy-final](https://github.com/humanlayer/humanlayer/blob/legacy-final/README.md)). The project now runs coding agents ([repo](https://github.com/humanlayer/humanlayer)). The design is still a widely copied reference.

- **Lifecycle.** `@require_approval` wraps a function. Calling it creates a `FunctionCall` (`run_id`, `call_id`, and a spec with `fn`, `kwargs` and Channel). The SDK then loops `sleep(3)` and polls until `status.approved` is set ([approval.py](https://github.com/humanlayer/humanlayer/blob/v0.7.9/humanlayer/core/approval.py#L374-L398), [models.py](https://github.com/humanlayer/humanlayer/blob/v0.7.9/humanlayer/core/models.py)). A denial needs a comment: a `Rejected` status without one raises an error ([models.py](https://github.com/humanlayer/humanlayer/blob/v0.7.9/humanlayer/core/models.py)).
- **What the agent sees.** If approved, the wrapper calls the real function. If denied, it returns `"User denied <fn> with message: <comment>"` to the model as the tool result. If the approval fetch itself fails, it returns an error string and does not run the function ([approval.py](https://github.com/humanlayer/humanlayer/blob/v0.7.9/humanlayer/core/approval.py#L236-L274)). Webhooks and caller-stored `state` let a stateless agent resume later ([response-webhooks.mdx](https://github.com/humanlayer/humanlayer/blob/v0.7.9/docs/core/response-webhooks.mdx)). Callers may supply their own `call_id`, such as an LLM `tool_call_id` ([run-ids-and-call-ids.mdx](https://github.com/humanlayer/humanlayer/blob/v0.7.9/docs/core/run-ids-and-call-ids.mdx)).
- **Reviewer policy.** The only control is `allowed_responder_ids` on a Slack Channel: "other messages will be ignored" ([models.py](https://github.com/humanlayer/humanlayer/blob/v0.7.9/humanlayer/core/models.py)). There are no thresholds and no self-approval rule.
- **Binding and enforcement.** The gate and the dispatch are the same in-process wrapper. The SDK displays `kwargs` and then calls `fn(*args, **kwargs)` ([approval.py](https://github.com/humanlayer/humanlayer/blob/v0.7.9/humanlayer/core/approval.py#L236-L263)). Nothing outside the agent process checks that the approved call is the one that ran.
- **Later local daemon (`hld`).** The approval manager for coding sessions has a `DangerouslySkipPermissions` mode with an optional expiry. While it is active, every approval is auto-approved with a comment, and the mode turns itself off once the expiry passes ([manager.go](https://github.com/humanlayer/humanlayer/blob/legacy-final/hld/approval/manager.go#L40-L66)). The MCP `request_approval` tool blocks on a channel until a decision arrives and has no timeout: "For the moment, we don't timeout approvals" ([server.go](https://github.com/humanlayer/humanlayer/blob/legacy-final/hld/mcp/server.go#L171-L199)).

### LangChain `HumanInTheLoopMiddleware`

- `interrupt_on` maps tool names to a policy. Decisions are `approve`, `edit` (same tool, new args checked against its schema), `reject` (skip with feedback) and `respond`. The docs warn not to use `respond` to deny side-effecting tools, "because its message is treated as a successful tool result" ([docs](https://docs.langchain.com/oss/python/langchain/human-in-the-loop)).
- A checkpointer is required. The caller resumes with `Command(resume=...)` on the same `thread_id`. Unanswered interrupts stay pending, and no timeout is documented. Reviewer identity and authorization are not covered ([docs](https://docs.langchain.com/oss/python/langchain/human-in-the-loop)).

### OpenAI Agents SDK

- `needs_approval` can be `True` or a per-call callable. If arguments can't be inspected safely, "the callable is not invoked and the call requires manual approval" (fail closed). Interruptions are approved or rejected on `RunState`, which can be serialized and resumed ([docs](https://openai.github.io/openai-agents-python/human_in_the_loop/)).
- Per-call decisions are "scoped to the specific call ID". `always_approve`/`always_reject` are sticky by tool identity, not by arguments, and they survive serialization. The docs warn that deserialization doesn't authenticate the snapshot, and that servers should reject client-supplied "replacement tool calls, arguments, approval records, or serialized state" ([docs](https://openai.github.io/openai-agents-python/human_in_the_loop/)).

**What they get right:** a denial reaches the model as feedback rather than an exception; there is a stable call ID; runs can park and resume; per-call checks fail closed. **What they get wrong (for open-approval's purposes):** the agent process enforces its own approvals. "Always approve" ignores arguments. Who may decide is out of scope. Waits can be unbounded.

## 2. Teleport Access Requests

- **Two request kinds.** A role request asks to assume an elevated role. A resource request names resource IDs, and Teleport picks the roles. The resulting certificate "is restricted to only allow access to the resources they were specifically approved for" ([overview](https://goteleport.com/docs/identity-governance/access-requests/), [resource requests](https://goteleport.com/docs/identity-governance/access-requests/resource-requests/)). Which resources can be requested is controlled by `search_as_roles` ([configuration](https://goteleport.com/docs/identity-governance/access-requests/access-request-configuration/)).
- **States.** `PENDING`, `APPROVED`, `DENIED`, `PROMOTED` (to an Access List) ([types.proto](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/api/proto/teleport/legacy/types/types.proto#L3456-L3470)). The request records requester and resolve reasons, plus `ResolveAnnotations` that are "included in the access_request.update event" for audit ([types.proto](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/api/proto/teleport/legacy/types/types.proto)).
- **Snapshotting policy.** `RoleThresholdMapping` is stored on the request "to avoid unexpected or inconsistent behavior due to review submission timing" ([types.proto](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/api/proto/teleport/legacy/types/types.proto#L3548-L3555)).
- **Reviewer policy.** `allow.review_requests.roles` plus `where` predicates decide who may review, and a matching deny overrides any allow. `thresholds` carry `approve`/`deny` counts (default 1) with `filter` predicates over reviewer roles and traits. Several thresholds act as alternatives. A request is denied when a deny count is met ([configuration](https://goteleport.com/docs/identity-governance/access-requests/access-request-configuration/)). The overview gives "two reviewers must grant access" as the dual-authorization example ([overview](https://goteleport.com/docs/identity-governance/access-requests/)).
- **Self-approval is banned in code.** "user cannot review their own request" ([access_request.go](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/lib/services/access_request.go#L905-L916)). A plugin submitting on a user's behalf "cannot apply a review on their own request". One author cannot review twice: "user %q has already reviewed this request" ([access_request.go](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/lib/services/access_request.go#L589-L600)).
- **TTLs.** The request TTL (pending) defaults to one hour. `max_duration` caps elevated access and "can never exceed fourteen days". The session TTL is bounded by the user's current session. `assume_start_time` defers start, and reviewers can override it. A reason can be `required` ([configuration](https://goteleport.com/docs/identity-governance/access-requests/access-request-configuration/)).
- **Grants are reusable within the window.** Elevated access can be used until the duration ends, "possibly across several sessions" ([configuration](https://goteleport.com/docs/identity-governance/access-requests/access-request-configuration/)). Long-lived access belongs in Access Lists instead ([overview](https://goteleport.com/docs/identity-governance/access-requests/)).
- **Revocation.** `tctl lock` can target an Access Request by UUID: "All connections using elevated privileges from the matching Access Request will be locked", and established connections are terminated. In `strict` mode, interactions are terminated when locks can't be guaranteed fresh ([locking](https://goteleport.com/docs/identity-governance/locking/)). The requester can also `tsh request drop` ([resource requests](https://goteleport.com/docs/identity-governance/access-requests/resource-requests/)).
- **Audit.** `access_request.create`, `.update`, `.review`, `.expire` and `.delete` ([events/api.go](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/lib/events/api.go#L208-L216)).
- **Waiting.** `tsh request create` waits until approval, then updates the user's certificates ([resource requests](https://goteleport.com/docs/identity-governance/access-requests/resource-requests/)). Plugins notify reviewers in Slack, PagerDuty and similar tools, and Slack supports native reviews ([configuration](https://goteleport.com/docs/identity-governance/access-requests/access-request-configuration/)).

**Gets right:** separate pending and access TTLs; reviewer rules as data; threshold filters; self-review blocked in the server; policy snapshotted per request; a typed audit event for each transition; a kill switch for live use. **Gaps for agents:** a Grant covers roles or resources, never one invocation's arguments.

## 3. Model Context Protocol

Citations are to the 2026-07-28 revision, the most recent dated revision in the specification repository ([changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)).

### Tool-call consent in the core spec

- "There **SHOULD** always be a human in the loop with the ability to deny tool invocations." Clients SHOULD "show tool inputs to the user before calling the server". Tool annotations "**MUST**" be considered untrusted unless they come from trusted servers ([tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [source](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/8ac6f19d8ba53dde4860021ab9e7f3e1187f120f/docs/specification/2026-07-28/server/tools.mdx#L33-L42)).
- "MCP itself cannot enforce these security principles at the protocol level", so hosts must "build robust consent and authorization flows" ([spec overview](https://modelcontextprotocol.io/specification/2026-07-28)).

### Elicitation

- **Form mode** is in-band. Responses are `accept`, `decline` or `cancel`. Servers "**MUST NOT**" use form mode for passwords, API keys, tokens or payment credentials ([elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)).
- **URL mode** sends the user out of band. Servers "**MUST NOT** provide a URL which is pre-authenticated". Against phishing, the server "**MUST** ensure that the user who started the elicitation request … is the same user who completes the authorization flow", for example by comparing the `sub` from the session cookie ([source](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/8ac6f19d8ba53dde4860021ab9e7f3e1187f120f/docs/specification/2026-07-28/client/elicitation.mdx#L603-L673)). Servers "**MUST** bind elicitation requests to the client and user identity" and "**MUST NOT** rely on client-provided user identification" ([source](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/8ac6f19d8ba53dde4860021ab9e7f3e1187f120f/docs/specification/2026-07-28/client/elicitation.mdx#L595-L630)).
- **An `accept` is not proof of a human.** An open spec issue notes that "an elicitation `accept` … only proves the client sent the message—not that a human did". The reporter allows in-chat approvals only for allowlisted, verified client IDs, and gives everyone else "a one-time browser link in the user's session" ([#3589](https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3589)).
- **Waiting (MRTR).** In 2026-07-28, servers return `InputRequiredResult` with an opaque `requestState`, and the client retries the original call ([changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)). Servers "**MUST** treat `requestState` as an attacker-controlled input" and protect its integrity. They SHOULD bind the principal, a short TTL and "a digest of its salient parameters". These "do not by themselves guarantee single-use", so one-time redemption "**MUST**" be enforced server-side ([source](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/8ac6f19d8ba53dde4860021ab9e7f3e1187f120f/docs/specification/2026-07-28/basic/patterns/mrtr.mdx#L231-L244)).

### Authorization

- MCP authorization is OAuth for the client-to-server hop, with RFC 8707 audience binding. Insufficient scope at runtime gets `403` with `error="insufficient_scope"`, and clients step up ([authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)). This covers whether a client holds a scope, not whether a human approved one call.

### Proposals about tool-call approval

- **SEP-2643 Structured Authorization Denials** (open draft) defines a denial envelope with remediation hints. Two hints cover approvals: one completed at a URL through elicitation, and one decided out of band by "a reviewer, a policy engine or a ticketing system" through Tasks ([PR #2643](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2643)).
- **SEP-2848 Out-of-Band Approval for Tool Calls** (open draft) builds on it. The server creates a task at a requestable denial. On approval it "re-evaluates policy, claims execution once, runs the tool, and reports a disposition that says whether the tool ran". The binding holds the effective arguments, the subjects or resources the call targets, and the revision of objects whose content determines the effect. "A grant counts only when it was issued on this task's own request and authorizes this exact invocation." It adds `approved-not-executed` and `outcome-unknown` dispositions. It rejects a shared canonical-arguments digest in favour of stored-argument comparison. The policy version is kept "for audit", but current policy is evaluated at the claim. The approver sees "the requester, the client and the delegation chain" ([PR #2848](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2848)).
- **Closed drafts:** SEP-2672, per-call approval with a WebAuthn passkey "to bind a user's approval to a specific tool call and set of arguments" ([PR #2672](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2672)); and an MPAS multi-party approval extension on Tasks ([PR #3263](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3263)).
- **Open, adjacent:** SEP-2817 carries client-asserted invocation context that is "explicitly not authorization evidence" ([PR #2817](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2817)).

**Gets right:** keep secrets and approval out of the model's channel; bind state to principal, request digest and TTL; single use is the server's job. **Gets wrong, or leaves open:** core MCP has no Reviewer, threshold or Grant. In-band `accept` is unverifiable. The approval drafts are not yet in the spec.

## 4. OpenID AuthZEN Access Request and Approval Profile (draft)

"AuthZEN Access Request and Approval Profile - Draft 1", published 3 December 2026 ([ARAP](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html)). SEP-2848 names it as a non-normative example backend ([PR #2848](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2848)).

- **Approval is not access.** "A denied decision remains a denial and MUST NOT be treated as access." After approval the PEP re-evaluates. The PDP "MUST NOT authorize a re-evaluation solely because the request contains a known `approval.id`" ([ARAP](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html)).
- **Lifecycle.** The task states are `pending`, `approved`, `denied`, `expired`, `cancelled`, `failed` (plus `partial` for bulk). A PEP that sees an unknown status "MUST treat the task as not approved" and "SHOULD fail closed" ([§11.5](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html#section-11.5)).
- **Binding and reuse.** Approvals carry a required `approved_until`. Approval scope defaults to an exact structural match on subject, resource, action and authorization-relevant context. A PEP "MUST NOT independently infer that a future request is covered" ([ARAP](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html)).
- **Reviewer policy.** The service "MUST evaluate approver eligibility, including self-approval, delegation, separation-of-duties, and conflict-of-interest policy". A step completed by an ineligible approver must not count ([§13.4.1](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html#section-13.4.1)).
- **Audit and waiting.** The service "MUST retain sufficient audit records to reconstruct the request, approval, denial, and completion result". The PEP polls with backoff, honours `Retry-After`, and stops at `expires_at`. Submissions take an `Idempotency-Key` ([ARAP](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html)).

## 5. Cedar and OPA as Reviewer-policy candidates

### Cedar

- Requests are principal, action, resource and context. The model is default deny, and "any satisfied forbid policy overrides it". A policy that errors "is skipped". The response includes the determining policies ([authorization](https://docs.cedarpolicy.com/auth/authorization.html)).
- The application supplies entities and context on each call, and schemas let policies be validated ([terminology](https://docs.cedarpolicy.com/overview/terminology.html)). Templates have only `?principal`/`?resource` slots ([templates](https://docs.cedarpolicy.com/policies/templates.html)).
- **Go:** `cedar-go` (v1.9.4, Nov 2026) implements the authorizer and schemas. It does not yet include the full validator (experimental only), partial evaluation or templates ([README](https://github.com/cedar-policy/cedar-go), [release](https://github.com/cedar-policy/cedar-go/releases/tag/v1.9.4)).
- **Fit.** "May Reviewer R decide Approval Request Q?" maps directly to principal = Person, action = `decide`, resource = Approval Request, with Requester, Represented User and Scope as attributes. A `forbid … when { principal == resource.representedUser }` rule expresses "no self-approval" per Scope, and forbid-wins means an admin's "allow self-approval" cannot silently override it. (This mapping is illustrative, not from a source.) The "skip on error" semantics need care: a broken `forbid` stops forbidding.

### OPA

- OPA embeds in Go (`github.com/open-policy-agent/opa/v1/rego`, `/v1/sdk`) or runs as a sidecar. A decision can be any JSON value, not just allow or deny ([integration](https://www.openpolicyagent.org/docs/integration)).
- Decision logs record `decision_id`, `input`, `result`, `path`, the bundle revision and a timestamp. `data.system.log.mask` erases or rewrites sensitive fields before upload, and `drop` rules filter events ([decision logs](https://www.openpolicyagent.org/docs/management-decision-logs)).

**Comparison.** Both keep policy out of code and take request data as input. Cedar's fixed decision shape and forbid-wins semantics suit an eligibility check. OPA suits "compute the reviewer set and threshold", but its free-form output means open-approval would have to validate it. Either way, record the policy version and determining-policy IDs with each Decision, as Teleport and SEP-2848 do.

## 6. HashiCorp Vault control groups (Enterprise)

- A controlled request returns a "limited duration response wrapping token" instead of data. Authorizers approve via `sys/control-group/authorize` with the token's accessor. The requester then unwraps to complete the original request ([control groups](https://developer.hashicorp.com/vault/docs/enterprise/control-groups), [API](https://developer.hashicorp.com/vault/api-docs/system/control-group)).
- Factors name identity groups with an `approvals` count, and every factor must be met. `controlled_capabilities` limits which operations trigger a factor ([control groups](https://developer.hashicorp.com/vault/docs/enterprise/control-groups)). Status shows `request_entity` and the list of `authorizations` ([API](https://developer.hashicorp.com/vault/api-docs/system/control-group)).
- A wrapping token is single-use, so "only a single party can ever unwrap" it, and a failed unwrap signals interception ([response wrapping](https://developer.hashicorp.com/vault/docs/concepts/response-wrapping)).

**Copy:** the approved result is a one-time handle bound to the original request, consumed once. **Gap:** the docs don't state a self-authorization rule; the tutorial only implies separation by group membership ([tutorial](https://developer.hashicorp.com/vault/tutorials/enterprise/control-groups)).

## 7. Google Cloud Privileged Access Manager

- An entitlement defines eligible requesters, whether a justification is required, the roles, a maximum duration and optional approvers. The roles are revoked when the grant ends ([overview](https://docs.cloud.google.com/iam/docs/pam-overview)).
- Up to two sequential approval levels, with up to five approvals per level. Service accounts and agent identities can be approvers (Preview). Pending requests expire after 24 hours. Requesters can withdraw requests or end grants early ([overview](https://docs.cloud.google.com/iam/docs/pam-overview)).
- "You can't approve your own request." "If any approver denies the grant, the grant moves to the `denied` state" ([approve/deny](https://docs.cloud.google.com/iam/docs/pam-approve-deny-grants)).
- Events go to Cloud Audit Logs. Grants are deleted 30 days after they end, but their logs are kept ([overview](https://docs.cloud.google.com/iam/docs/pam-overview)).

## 8. Preloop (open-source agent control plane)

Preloop is Apache-2.0 ([repo](https://github.com/preloop/preloop)). Its approval architecture doc ([approvals.md](https://github.com/preloop/preloop/blob/923f681956f927a181f2f1e61633500e23205525/docs/architecture/approvals.md)) describes:

- **Workflows.** An `ApprovalWorkflow` per tool has approver users or teams, `approvals_required`, `timeout_seconds` and `timeout_decision`, which is "`decline` by default, or `approve`".
- **Audit timeline.** Every transition is an `ApprovalEvent`: creation, notification fan-out, opens, votes with actor and Channel, escalation, bypass resolution, expiry.
- **Waiting.** Short windows block the call. Long windows "park" the execution and return `parked_for_human` to the agent. Transport failures and timeouts fail closed by default, but explicit fail-open exists for transport errors and HTTP 5xx. A local CLI "pause" skips approval for up to 24h and "is not audited server-side yet".
- **Links.** Email and webhook links append `?token=` "so a signed-out recipient can still be answered through the public token endpoints".

## Copy

Each item names the open ticket it most informs.

1. **Approval is not access; authorize at dispatch.** The Tool Gateway's Authorization re-checks the Grant against current policy and the exact invocation right before dispatch. Holding an approval ID is never enough on its own (ARAP, SEP-2848). (#8, #12)
2. **Exact-Action Grant binding covers more than arguments.** Bind effective arguments with defaults resolved, the target identities, Runtime, Represented User, policy version and expiry. Where content matters, also bind the target's revision (SEP-2848). (#7, #8)
3. **Claim once, then report what happened.** Consume a one-time Grant atomically with a start record. Distinguish approved-not-executed, executed, execution error and outcome unknown, and never auto-retry an unknown write (SEP-2848; MRTR's "single-use MUST be enforced server-side"). (#8, #12)
4. **Two TTLs.** One for how long an Approval Request may stay pending, one for how long a Grant lives, each capped by policy (Teleport request TTL vs `max_duration`; PAM's 24h pending expiry; ARAP `approved_until`). (#8)
5. **Snapshot the Reviewer requirements onto the Approval Request when it is created**, and record the policy version on each Decision (Teleport `RoleThresholdMapping`; SEP-2848 policy-version note). (#9)
6. **Reviewer rules as data:** eligibility predicates, approve/deny thresholds with filters, a deny override, one Decision per Reviewer, and a server-enforced self-approval ban unless the Scope allows it (Teleport, PAM, ARAP §13.4.1). (#9)
7. **Cedar for Reviewer eligibility** (default deny, forbid wins, determining policies in the result), using `cedar-go`. Plan around its missing validator and templates. (#9, #5)
8. **Revocation that cuts live use**, by Grant ID, checked at every Authorization. Treat an unknown state as not approved and fail closed (Teleport locks; ARAP §11.5). (#8)
9. **Typed audit events per transition** with reasons and annotations, plus a per-request timeline: create, notify, open, decide, expire, revoke, authorize, outcome (Teleport `access_request.*`; Preloop `ApprovalEvent`; ARAP reconstructability). Mask sensitive fields before they are written (OPA `system.log.mask`). (#13, and audit under #1)
10. **Agent experience.** A stable Approval Request ID, and a structured "approval required" result that says to tell the user and wait, not retry. A denial reaches the model as feedback (HumanLayer, LangChain). Long waits park and resume (Preloop, OpenAI `RunState`). Polling has backoff, `Retry-After` and a stop at expiry, and submissions are idempotent (ARAP). (#12)
11. **Links never authenticate or decide.** A link opens the authenticated request page, and the Person who decides must be an eligible Reviewer, proven by the OIDC session (MCP URL-mode: no pre-authenticated URLs, and the same user must complete the flow). (#13, #11)
12. **Show the Reviewer who is asking:** Requester, Represented User and Integration, with a trusted preview only (SEP-2848 "requester, client and delegation chain"; MCP "show tool inputs"). (#13)

## Avoid

1. **Enforcement inside the agent process.** HumanLayer's decorator and the HITL SDKs gate and dispatch in the same process the model drives. The Tool Gateway must enforce, and the service must be the only one that decides.
2. **Treating a client-side confirmation as a Decision.** An MCP elicitation `accept` or an in-chat button from an unverified client proves nothing about a human (#3589). Only an authenticated Reviewer on a Channel with a Linked Account or the OIDC inbox counts.
3. **Sticky "always approve" keyed by tool name alone** (OpenAI Agents SDK). A reusable Grant must still match its full Scope, and a change to the destination, action or payload needs a fresh approval.
4. **Timeouts that approve** (Preloop's `timeout_decision: approve`), and **fail-open switches** or local "pause" bypasses without server-side audit. Expiry is always a denial, and an outage fails closed.
5. **Bearer tokens in approval links** that let a signed-out holder decide (Preloop `?token=`), and pre-authenticated URLs (forbidden by MCP URL mode).
6. **Unbounded waits** (HumanLayer `hld` has no approval timeout; LangChain interrupts stay pending). Every Approval Request expires.
7. **A global "skip all approvals" mode**, even a time-boxed one (`DangerouslySkipPermissions`). A time-boxed access lease should be an explicit, Scoped, audited Grant.
8. **Trusting client-asserted identity, annotations or state.** MCP: annotations are untrusted, `requestState` is attacker-controlled, and invocation context is "not authorization evidence". The service resolves the Runtime and Represented User itself.
9. **Requiring every Reviewer's client to reproduce a canonical digest.** SEP-2848 dropped a shared digest in favour of server-stored arguments. open-approval computes the digest server-side from trusted gateway fields only and stores what was approved.
10. **Policy evaluation errors that silently widen access.** Cedar skips a policy that errors, so test that a broken `forbid` fails safe, and alert on evaluation errors.

## Notes on sources

- HumanLayer citations use the `v0.7.9` and `legacy-final` tags, because the default branch no longer contains the SDK.
- SEP-2643, SEP-2848 and ARAP are drafts and may change. Cite them as design input, not as standards.
- Cedar's "analyzable" claim is the project's own ([cedar-go README](https://github.com/cedar-policy/cedar-go)). This survey did not evaluate the analysis tools.
- Teleport's Access Request docs cover Enterprise features. The Community edition previews role requests through the CLI only ([overview](https://goteleport.com/docs/identity-governance/access-requests/)).
