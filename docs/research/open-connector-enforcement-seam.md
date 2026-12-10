# Open Connector: where to run an Authorization before dispatch

Research for [#3](https://github.com/homelab-0/open-approval/issues/3). Sources are upstream
[oomol-lab/open-connector](https://github.com/oomol-lab/open-connector) at commit
[`68f4da9`](https://github.com/oomol-lab/open-connector/tree/68f4da98921d8ecbead6f753ea3d999542dde778)
(2026-12-10). Every `path:line` below refers to that commit. Line numbers will drift, so
re-check them against a newer `main` before writing a patch.

## Answer

**Hook point:** inside `ActionRunner.runAction`, in the executor closure. The call goes after
`resolveExecutionTarget(...)` has returned the final connection and the provider executor has
loaded, and just before `withProviderHttpDispatchResult(...)`. That is between
`src/server/actions/action-runner.ts:155` and `:157`. Every action call reaches this point,
whether it came in over MCP or HTTP, and whether the target is local, SaaS or Marketplace. At
that point the runner has already done three things:

- the existing policy layers allowed the action (`action-runner.ts:115-122`)
- the input passed JSON-Schema validation (`src/core/execution.ts:30-42`)
- the connection was resolved and re-authorized against the token's connection grant and scope
  (`src/execution-target.ts:109-130`)

Nothing has been dispatched yet.

**What is available there:**

- the action (id, service, `operationType`)
- the resolved connection (`ConnectionSummary`: id, name, scope, authType)
- the validated input
- the `executionId`
- the caller (`"mcp"` or `"http"`)
- `runtimeTokenId` and the token's `scope`

That covers all three things #3 asks for. Two caveats:

- **The input is not canonicalized.** Schema defaults are not filled in, so an input that
  omits a default field and one that sets it explicitly produce different digests.
- **Runtime identity can be missing.** `runtimeTokenId` is present only when the caller used a
  stored runtime token (`oct_…`) or an OAuth access token. It is absent for the static
  `OOMOL_CONNECT_RUNTIME_TOKEN`, for JWT bearers, for the admin token on `/v1/actions`, and
  when `authMode` is `none`.

**Smallest change:** add an opt-in, disabled-by-default `authorizeAction` callback, about 40
lines in all:

- an option on `ActionRunnerOptions`, threaded through `createConnectApp` and
  `createConnectorRuntime`
- one awaited call at the hook point
- a mapping from deny to `forbidden`/403 and from a failure to `unavailable`/503, using the
  existing `ExecutionError`

Provider credentials are never passed to the callback, and existing policy enforcement is
unchanged. Upstream has already merged an opt-in hook of this shape from an outside contributor:
`providerHttpDispatch` ([PR #643](https://github.com/oomol-lab/open-connector/pull/643)). That
makes an upstream PR realistic. Carry the same diff as a patch only until the PR lands.

**`providerHttpDispatch` is the wrong seam.** It is the only extension point that exists today.
It sees individual HTTP attempts, not the action. It never sees the input or the runtime token,
and it doesn't cover remote, SDK or socket transports.

**Fail-closed prerequisites, whichever option is chosen:**

- Deny when `runtimeTokenId` is missing.
- Block `/v1/proxy/*`, which bypasses `ActionRunner`, with `OOMOL_CONNECT_BLOCKED_PROXIES=*`.
- Remember that an HTTP `Idempotency-Key` replays a cached denial for 24 hours.

## Call path

### Shared core: `ActionRunner`

`ActionRunner` describes itself as the "shared execution boundary for HTTP, MCP, and future
local callers" (`src/server/actions/action-runner.ts:67-70`). Only two call sites exist:
`src/mcp.ts:409` and `src/server/api/runtime-execution-routes.ts:64`.

1. **`run()` sets the scope.** It wraps everything in `withRuntimeExecution`, which installs the
   provider network policy and the `providerHttpDispatch` scope for the operation
   (`action-runner.ts:77-85`; `src/core/runtime-execution.ts:57-65`).
2. **`runAction()` evaluates policy.** It looks up the catalog action, mints `executionId`
   (`:101`) and summarizes input for the run log before anything runs. The comment at `:110`
   warns that "an executor may change the input object it receives". It then evaluates the
   policy snapshot (`:115`). On a deny, the result is a failure and nothing is dispatched
   (`:121-122`).
3. **It loads the definition** (`:127`) and calls `executeProviderAction(definition, closure,
   input.input, context)` (`:130-195`).
4. **`executeProviderAction` validates.** It validates `input` against the action's
   `inputSchema` and returns `invalid_input` on failure. Only then does it call the closure
   with the same input object (`src/core/execution.ts:30-42`). Validation uses
   `@cfworker/json-schema`'s `Validator.validate` (`src/core/validation.ts:19-26,33`), which
   reports errors and does not apply schema defaults. Executors apply defaults themselves; for
   example, `src/providers/github/runtime-issue.ts:277` sets `perPage ?? 30`.
5. **The closure dispatches.** It runs in five steps (`action-runner.ts:132-188`):
   1. `resolveExecutionTarget` (`:133-143`) authorizes the connection summary against the
      connection grant. It then resolves the credential, which may refresh OAuth, and
      re-authorizes the resolved identity before returning (`src/execution-target.ts:99-130`).
      The result is `local` (with a `getCredential` closure), `saas` or `marketplace`
      (`execution-target.ts:82-85,138-161`).
   2. It loads the local executor if the target is local (`action-runner.ts:144-154`).
   3. It checks for an abort (`:155`). ← **the proposed Authorization goes here**
   4. It dispatches inside `withProviderHttpDispatchResult` (`:157-187`): remote SaaS
      (`:168-179`), Marketplace (`:181-182`) or the local executor (`:183`). Credentials reach
      the executor only through `context.getCredential` (`:190-194`).
6. **Errors become results.** `ExecutionError` (including `ExecutionPolicyError`),
   `SaasError`, dispatch denials and `ConnectionError` all become `{ ok: false, error }` with
   a `failureKind` (`:199-222`).
7. **It writes a run log.** The log carries `runtimeTokenId`, `scope`, the policy decision and
   the input and output summaries (`:226-245`). Persisting it is best-effort (`:247-256`).

### MCP entry

1. **Route.** `POST /mcp` passes `getPolicySnapshot` and
   `runtimeGrant: readRuntimeGrant(context)` into a fresh stateless MCP server
   (`src/server/api/mcp-routes.ts:56-68`; `src/mcp.ts:223-230`).
2. **Tool.** `execute_action` (`mcp.ts:210-215`) calls `executeAction` (`:376-439`). It loads
   the policy snapshot (`:392-397`). When a `connectionName` is given and the action is
   allowed, it pre-checks the named connection against the grant (`:398-408`).
3. **Runner.** It then calls `actions.run({ caller: "mcp", runtimeTokenId:
   options.runtimeGrant?.tokenId, scope: options.runtimeGrant?.scope, … })` (`:409-419`). A
   failure comes back as `ok: false` with the error code (`:424-432`).

### HTTP entry

1. **Route.** `POST /v1/actions/:actionId` (`runtime-execution-routes.ts:103-250`) reads
   `input`, `redactInputPaths` and `connectionName`, plus an optional connection id from the
   `x-oo-connector-app-id` header (`:123`), and the runtime grant (`:124`). It loads the
   policy snapshot (`:125-135`). Policy-denied actions go straight to the runner so the denial
   is audited (`:136-150`).
2. **Idempotency.** With an `Idempotency-Key`, the route claims a key. The request hash covers
   `actionId`, `connectionName`, `connectionId`, the canonicalized `input` and `runtimeTokenId`
   (`:177-206`; `src/server/actions/action-idempotency.ts:64-74,87-101`). It then executes and
   stores the response for replay (`:228-244`).
3. **Runner.** `executeRuntimeAction` calls `actions.run({ caller: "http", runtimeTokenId:
   runtimeGrant?.tokenId, scope: runtimeGrant?.scope, … })` (`:53-75`).
4. **Proxy route.** `POST /v1/proxy/:service` (`:252-294`) is a separate path. It calls
   `ProxyRunner.run`, which never touches `ActionRunner` and passes no runtime token id
   (`:281-288`; `src/server/proxy/proxy-runner.ts:32-40`). `ProxyRunner` evaluates only
   `evaluateProxy` (`proxy-runner.ts:91`), resolves the target (`:115-123`) and sends a
   caller-supplied method, endpoint and body with the connection's credential (`:164-178`).

### How MCP and HTTP differ before the seam

| | MCP `execute_action` | HTTP `POST /v1/actions/:id` |
|---|---|---|
| Reaches `ActionRunner.run` | yes, `mcp.ts:409` | yes, `runtime-execution-routes.ts:64` |
| `caller` | `"mcp"` | `"http"` |
| Connection selector | `connectionName` only | `connectionName` or the `x-oo-connector-app-id` header (`:123`) |
| Early connection check | yes, when a name is given (`mcp.ts:398-408`) | no; the runner checks |
| Idempotency | none (`docs/runtime-api.md:554-556`) | optional `Idempotency-Key`; the response is cached for 24 hours, failures included (`runtime-execution-routes.ts:228-244`; `docs/runtime-api.md:544-547`) |
| Admin-token caller allowed | no | yes (`src/server/api/auth.ts:125-133,364-366`); no runtime grant, so no `runtimeTokenId` |
| Raw passthrough | none | `/v1/proxy/:service` bypasses `ActionRunner` |

After `ActionRunner.run`, both paths are identical. That is why the seam belongs in the
runner, not in either entry point.

## What the hook can see

### Runtime identity

The auth middleware sets a per-request `RuntimeGrant` (`auth.ts:61-65`), but only in two cases:

- **Stored runtime token** (`oct_…`): the grant's `tokenId` is the token's database id
  (`auth.ts:382-385`; `src/server/storage/runtime-token-service.ts:119-139`).
- **OAuth access token** (`authMode` `oauth` or `mixed`): the grant is the backing runtime
  token's id (`auth.ts:391-396`; `src/server/oauth/token-endpoint.ts:411-444`, see `:435-436`).
  The OAuth client id is not carried. Every OAuth client backed by the same runtime token
  therefore looks like one Runtime.

No grant, and so no `runtimeTokenId`, in these cases:

- the static `OOMOL_CONNECT_RUNTIME_TOKEN` (`auth.ts:245,253-254`)
- runtime JWTs, whose verifier returns only a boolean (`auth.ts:387-388`;
  `src/server/api/runtime-jwt.ts:7`)
- `authMode: "none"` (`auth.ts:239-240`)
- no auth configured (`auth.ts:246-249`)
- the admin bearer on `/v1/actions/:id` (`auth.ts:125-133`)

Under open-approval's rule that "the Tool Gateway derives the Runtime from the credential that
made the call", only stored tokens and OAuth tokens give a usable Runtime. The adapter must
**deny when `runtimeTokenId` is undefined**. `RunActionInput` carries `runtimeTokenId` and
`scope` explicitly (`action-runner.ts:51-53`). The `ActionPolicySnapshot` keeps only the scope
(`src/core/action-policy.ts:99-100`), so read identity from the input, not from the policy.

### Canonical invocation material

| Field | Available at the seam | Source |
|---|---|---|
| Resolved action id, service | `action.id`, `action.service` | `action-runner.ts:88` |
| Operation class | `action.operationType`: `read`, `write` or `destructive` | `src/core/types.ts:228,246` |
| Required provider scopes | `action.requiredScopes`, `action.providerPermissions` | `types.ts:250-252` |
| Resolved connection | `connection.kind`, plus `connection.summary` with `id`, `service`, `connectionName`, `authType`, `scope`, `default`, `virtual`, `profile` | `src/execution-target.ts:82-85`; `src/connection-service.ts:46-64` |
| Input | `actionInput`, after schema validation, **before** executor defaults | `execution.ts:30-42`; `validation.ts:19-26` |
| Caller hints for redaction | `input.redactInputPaths` (RFC 6901 pointers) | `action-runner.ts:42-46` |
| Execution id | `executionId` (random, one per run) | `action-runner.ts:101` |
| Gateway policy version | `input.policy.state.updatedAt` | `action-policy.ts:103` |
| Runtime | `input.runtimeTokenId`, `input.scope` | `action-runner.ts:51-53` |

Not available at the seam:

- **Connection credential revision.** The store has a `revision` column, but
  `ConnectionSummary` does not expose it. Upstream says the dispatch identity "does not attest a
  credential revision" (`docs/provider-http-dispatch.md`, "Identity").
- **The HTTP `Idempotency-Key` or request hash.** Neither is passed into `RunActionInput`.
- **The OAuth client id.**

**A digest you can build today:** take the canonicalization upstream already uses for
idempotency (sorted keys, depth-limited, `action-idempotency.ts:87-101`) and hash
`{ actionId, connection.summary.id, canonical(input), runtimeTokenId }`. Use the *resolved*
connection id, not the requested name the idempotency hash uses. Compute the digest at the seam,
before dispatch, because executors may mutate the input. Without default filling, a Grant binds
to the input as sent. An agent that re-sends a call with a default now spelled out needs a
fresh approval. That fails closed, which is acceptable.

## Options

### A. Patch (fork) Open Connector

Insert the call at `action-runner.ts:156`, add the option to `ActionRunnerOptions`
(`:28-37`), and thread it through:

- `ConnectAppOptions` (`src/server/connect-app.ts:43-87`) into `new ActionRunner(...)`
  (`:179-190`)
- `ConnectorRuntimeOptions` (`src/server/connector-runtime.ts:67-124`) into `createConnectApp`
  (`:233-259`)

Sketch (illustrative, not compiled):

```ts
// ActionRunnerOptions
authorizeAction?: (
  request: Readonly<{
    caller: RunLogCaller; runtimeTokenId?: string; scope?: string; executionId: string;
    action: { id: string; service: string; operationType: ActionOperationType };
    connection: { kind: ExecutionTarget["kind"]; id?: string; connectionName?: string; scope?: string };
    input: unknown; redactInputPaths: readonly string[]; policyUpdatedAt?: string;
  }>,
  signal?: AbortSignal,
) => Promise<{ allow: true } | { allow: false; code: string; message: string }>;

// action-runner.ts, between :155 and :157
if (this.options.authorizeAction) {
  let decision;
  try {
    decision = await this.options.authorizeAction({ /* fields above, from action/target/actionInput/input */ }, input.signal);
  } catch {
    throw new ExecutionError("authorization_unavailable", "Action authorization is unavailable.", "unavailable");
  }
  if (!decision?.allow) throw new ExecutionError(decision?.code ?? "authorization_denied",
    decision?.message ?? "Action was not authorized.", "forbidden");
}
```

The existing handler at `action-runner.ts:202-205` already turns an `ExecutionError` into a
failed result with a `failureKind`. HTTP maps `forbidden` to 403 and `unavailable` to 503
(`src/server/api/runtime-api.ts:454-470`), and MCP returns `ok: false` with the code
(`mcp.ts:424-432`). The run log records the failure (`action-runner.ts:226-245`).

- **Pros:** exact seam, every field available, small diff.
- **Cons:** the fork has to track a fast-moving upstream (commits land daily). The standalone
  server (`src/server/index.ts:74-110`) builds its options from environment variables, so a
  patched Docker image would also need environment wiring for the callback. Alternatively, the
  adapter can ship as a small host that embeds the npm package (`docs/headless.md`: "Your
  application owns the HTTP server").
- **License:** modified Apache 2.0. Modification and self-hosting are allowed. The extra
  restriction covers offering Open Connector as a hosted connector service (`LICENSE.txt`, §1a).

### B. Use an existing extension point

Upstream has no action-level hook: no "before action", "authorize" or approval callback in
`src/`. The candidates fall short:

- **`providerHttpDispatch`** (`src/core/provider-http-dispatch.ts:53-65`;
  `docs/provider-http-dispatch.md`) is unsuitable for Authorization:
  - It runs once per HTTP attempt, not per action, so a multi-request action can cause side
    effects before a later attempt is denied (as its docs say).
  - Its context has only operation, service, action id, execution id and connection id and name
    (`provider-http-dispatch.ts:5-13`). It has no input, no runtime token and no caller.
  - A denial always surfaces as `rate_limited`/429 (`:47-51`; docs, "Admission and denial").
  - It does not cover SDK transports, WebSockets, IMAP/SMTP or remote SaaS/Marketplace
    execution (docs, "Coverage").
  - It is wired only for embedding hosts. The standalone server never sets it
    (`connector-runtime.ts:96,238`; absent from `src/server/index.ts:74-110`).

  At most it could serve as a coarse backstop, for example a connection-level lease. It cannot
  enforce an Exact-Action Grant.
- **A front proxy or host middleware ahead of `/mcp` and `/v1`** sees the bearer token and the
  raw body. It doesn't know the resolved default connection, would have to parse MCP JSON-RPC
  itself, and leaves a gap between check and dispatch. Not exact.
- **`ConnectAppOptions`** offers no way to inject or wrap the `ActionRunner`, which is built
  internally (`connect-app.ts:179-190`).

### C. Upstream PR (recommended)

Propose option A as an opt-in, disabled-by-default `authorizeAction` on `createConnectorRuntime`
and `createConnectApp`, modeled on PR #643's framing:

- host-owned decisions
- a frozen, allowlisted context with no credentials or profile
- explicit fail-closed semantics
- documented coverage limits

PR #643 was an outside contribution, merged as a narrowed replacement for #639. Upstream asks
for `npm run fix-check` and targeted tests (`CONTRIBUTING.md`, "Before Opening a Pull
Request"). Contributors grant OOMOL relicensing and commercial-use rights (`CONTRIBUTING.md`,
"Contribution License"; `LICENSE.txt`, §2). Worth including in the same PR or a follow-up:

1. **Same hook on `ProxyRunner`**, with `{ method, endpoint, query, body }` as the invocation,
   or a documented "block proxies" requirement.
2. **Pass the idempotency key hash** (HTTP) into `RunActionInput`, so open-approval can
   deduplicate retries.
3. **Don't cache authorization denials** under an `Idempotency-Key` (release the claim), so a
   retry after approval runs.
4. **Optional `onResult(outcome)`** on an allow, so the host can record success, failure or
   unknown outcome against a consumed one-time Grant.

Until the PR merges, run option A as a patch carrying the identical diff, so moving to upstream
changes nothing for the adapter.

## Fail-closed considerations

- **Missing Runtime identity.** Deny whenever `runtimeTokenId` is undefined (see the identity
  section). Deployments should issue stored runtime tokens or OAuth tokens per Runtime, not the
  static token or JWTs.
- **Approval-service outage or timeout.** The callback must enforce its own deadline, honor
  `signal`, and turn any exception or malformed reply into a deny (`unavailable`/503 in the
  sketch). Nothing is dispatched, so a client may retry.
- **Proxy bypass.** `/v1/proxy/:service` never reaches `ActionRunner`. Set
  `OOMOL_CONNECT_BLOCKED_PROXIES=*` (`docs/configuration.md:39`; `src/server/index.ts:100`). It
  is a deployment-layer block, and every layer's blocks are checked before any allow
  (`action-policy.ts:154-165`). The other fix is to extend the hook to `ProxyRunner`.
- **Recursion and egress policy.** Code inside `runAction` runs within the provider network
  policy and `providerHttpDispatch` scope (`runtime-execution.ts:57-65`). The callback must call
  open-approval with its own client, not a provider fetcher. Upstream's docs give the same
  advice for arbiter RPCs, and `globalThis.fetch` is not patched.
- **Credential refresh happens before the hook.** `resolveExecutionTarget` may refresh an OAuth
  token before returning (`execution-target.ts:125-128`). That is credential housekeeping, not
  the action, and it is already gated by the connection grant (`:124`). Moving the hook earlier
  would lose the re-check of the resolved identity (`:130`).
- **Idempotent HTTP retries replay denials.** A denied or pending response is stored for 24
  hours under its `Idempotency-Key` (`runtime-execution-routes.ts:238-244`;
  `docs/runtime-api.md:544-547`). After approval, the agent must retry with a new key, unless
  upstream change 3 lands. MCP has no key at all, so open-approval cannot tell a retry from a
  new call. A one-time Grant is spent by the first attempt.
- **Unknown write outcome.** Once the hook returns allow and a one-time Grant is consumed,
  dispatch can still fail. The failure may be a transport error after the request was sent, a
  provider error, or cancellation (`action-runner.ts:196-222`). Without upstream change 4,
  open-approval sees nothing after the allow. The adapter has to treat every consumed Grant as
  "outcome unknown until reported", either through the hook's completion callback or by
  reading the Open Connector run log by `executionId`.
- **Input mutation.** Executors may mutate the input object (`action-runner.ts:110`). Digest
  and preview must come from a deep, canonical copy taken at the seam.
- **Only actions are covered.** Trigger subscriptions run through `TriggerRunner`
  (`connect-app.ts:192-200`), not `ActionRunner`. The hook doesn't cover them; they are out of
  scope for #3.
- **Remote targets are covered.** The seam sits before the switch on `target.kind`
  (`action-runner.ts:168-183`), so SaaS and Marketplace executions are authorized too, unlike
  with `providerHttpDispatch`.
