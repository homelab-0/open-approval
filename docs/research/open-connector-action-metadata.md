# What privileged-action metadata does upstream Open Connector expose?

Research for [#2](https://github.com/homelab-0/open-approval/issues/2), feeding [#7](https://github.com/homelab-0/open-approval/issues/7) (Scope and permission model).

**Source:** [oomol-lab/open-connector](https://github.com/oomol-lab/open-connector) at commit
`68f4da98921d8ecbead6f753ea3d999542dde778` (2026-12-10). All `path:line` citations refer to that commit. To open one, use
`https://github.com/oomol-lab/open-connector/blob/68f4da98921d8ecbead6f753ea3d999542dde778/<path>#L<line>`.

**Two naming collisions to keep in mind:**

- Upstream `scope` is an opaque tenant isolation label stored on runtime tokens, connections and runs. It is **not** our
  **Scope** (GLOSSARY).
- Upstream `requiredScopes` and `grantedScopes` are provider OAuth scopes. They aren't our **Scope** either.

## Answer

Open Connector knows four kinds of things about an action, and they differ in who controls them:

1. **Catalog metadata** for each action: `id` (`<service>.<name>`), `service`, `operationType` (`read` / `write` /
   `destructive`), `requiredScopes`, `providerPermissions`, and the input and output schemas. The gateway owns all of it,
   since it is compiled from provider definitions in the repo, and the caller can't change it. But `operationType`,
   `requiredScopes` and `providerPermissions` are **declared hints that nothing in the gateway enforces**. Upstream says
   `operationType` is "not a risk level or an authorization rule", and policy matches on action id only. For custom MCP
   servers, `operationType` comes from the remote server's own tool annotations.
2. **Connection identity**: a stable connection `id` (random UUID), `service`, the stored `connectionName`, `authType`,
   upstream `scope`, and a `profile` (`accountId`, `displayName`, `grantedScopes`). The gateway resolves the connection
   server-side from the caller's selector and checks it against the token's upstream `scope` and `allowedConnections`.
   `profile.accountId` is provider-verified only when the provider's credential validator returned an identity. Otherwise
   it falls back to non-secret, admin-entered credential fields, or to a `<service>:<authType>` placeholder.
   `grantedScopes` is "for display only".
3. **Runtime token policy**: a persistent token (`oct_…`, hashed at rest) carries `allowedActions`, `blockedActions`,
   `allowedProxies`, `allowedConnections`, `allowedTriggers`, an immutable upstream `scope`, and `allowConnect`. It is
   layered under deployment (env) and runtime (stored) allow/block lists. Policy matches exact ids, `<service>.*` or `*`.
   Only the admin sets these, so they are gateway-controlled. They are mutable, though, and tokens have no expiry.
   JWT-authenticated callers get **no** token id, upstream `scope` or token policy.
4. **Per-call request data** comes from the caller: the action id it picks, the raw `input`, the connection selector
   (`alias` / `connectionName` / `x-oo-connector-app-id`), `redactInputPaths` and `Idempotency-Key`. The input is
   validated against the action's schema, but it is still the caller's data.

**What is safe for a Scope or a Reviewer preview:** key a **Scope** on gateway-controlled identifiers. Those are the
Runtime (persistent token id), the action `id`, the resolved connection `id`, and the upstream `scope` as a Tenant
partition. Show the Reviewer the catalog's provider name, action id and description, the `operationType` labelled as
the gateway's declared effect, the declared `requiredScopes` and `providerPermissions`, and the resolved connection's
name and account label. Treat `operationType` as a **hint that can only make a request stricter**: it may route an
action to approval, but it must never be the only thing that lets an action through. Raw `input` must not go into the
preview. Bind it by digest for an Exact-Action Grant. The `/v1/proxy/:service` route sends arbitrary method, path and
body with no `operationType` at all, so action-level metadata can't govern it.

Upstream has no approval concept of its own. Its README hands "human approval" to Open Flow (`README.md:93`). The only
pre-dispatch hook, `providerHttpDispatch`, runs per HTTP attempt. Its context includes the action id and resolved
connection id, but not the runtime token or the input.

## 1. Action catalog metadata

### Shape

`ActionDefinition` (`src/core/types.ts:227-268`):

| Field                                         | Meaning upstream                                                                                                                      |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                                          | "Globally unique action id, usually `<service>.<name>`" (`:238`); built as `` `${service}.${input.name}` `` (`src/core/provider-definition.ts:33`) |
| `service`, `name`                             | Owning provider and provider-scoped name (`:240-242`)                                                                                 |
| `description`                                 | Human-readable summary (`:244`)                                                                                                        |
| `operationType`                               | `"read" \| "write" \| "destructive"`, "Whether the action reads, changes, or destructively changes provider state" (`:227-228`, `:245-246`) |
| `authTypes`                                   | Supported credential types (`:247-248`)                                                                                               |
| `requiredScopes`                              | "Provider-native OAuth scopes, permission names, or capability strings needed for this action" (`:249-250`)                          |
| `providerPermissions`                         | "Provider-native permissions or scopes users must grant" (`:251-252`)                                                                 |
| `inputSchema` / `outputSchema`                | JSON Schema; input is validated before the executor runs (`:253-256`)                                                                 |
| `followUpActions`, `asyncLifecycle`           | Navigation hints (`:257-267`)                                                                                                         |

The type's own comment says: "Action definitions are catalog data. They must not depend on credentials, network calls,
or executor code" (`src/core/types.ts:233-234`). At runtime, `/v1/actions/:id` adds an `execution` block
(`locallyExecutable`, `catalogOnly`, `needsCredential`, `noAuthRunnable`), as described in `docs/catalog-format.md:17-22`
and serialized in `src/server/api/runtime-api.ts:136-153`.

### Where it comes from

- **Built-in providers:** hand-written `src/providers/<service>/definition.ts`, compiled into generated catalog JSON
  that "must not be hand-edited" (`docs/catalog-format.md:3-15`). Contributors are told to "Use provider-native
  `requiredScopes` and `providerPermissions`; do not invent private aliases" (`.codex/skills/add-provider/SKILL.md:84`).
  Example: `github.delete_repository` is `destructive` with `githubDeleteRepoScopes`, and `github.create_repository` is
  `write` (`src/providers/github/actions.ts:641-644`, `:699-702`). A grep of `operationType: "…"` literals under
  `src/providers/` finds about 13.1k `read`, 4.1k `write` and 2.0k `destructive`.
- **Custom MCP servers** (admin-added, `docs/custom-mcp.md:3`, `:33`): each remote tool becomes an action whose
  `operationType` is `read` if `annotations.readOnlyHint === true`, else `write` if `destructiveHint === false`, else
  `destructive`. `requiredScopes` and `providerPermissions` are always `[]` (`src/custom-mcp/runtime.ts:58-69`). The
  description comes from the remote server (`:63`). The MCP spec says "clients **MUST** consider tool annotations to be
  untrusted unless they come from trusted servers"
  ([MCP 2025-06-18, Tools › Tool](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)).
- **Marketplace:** the remote allowlist is *intersected with the local catalog* (`docs/marketplace.md:11`;
  `src/marketplace/marketplace-service.ts:269`). The metadata therefore still comes from the local catalog.

### How much the gateway relies on it

- Upstream explicitly disclaims `operationType` as a control: "This is the provider-side state effect of the action's
  most powerful valid input, not a risk level or an authorization rule" (`docs/catalog-format.md:24-29`).
- No enforcement path reads it. Outside provider definitions, `operationType` only shows up where it is serialized for
  discovery: `src/mcp.ts:442,457`, `src/server/api/runtime-api.ts:65,142`, `src/server/api/runtime-catalog-routes.ts:29,45`
  and `src/server/api/openapi.ts`. Policy evaluation uses only `action.id`
  (`src/core/action-policy.ts:121-152`, `evaluate(action: Pick<ActionDefinition, "id">)`).
- `requiredScopes` and `providerPermissions` are likewise only serialized: in MCP (`src/mcp.ts:445-461`), in `/v1`
  (`src/server/api/runtime-api.ts:143-144`) and in the agent guide (`src/server/api/action-markdown.ts:50-52`). Nothing
  compares them with a connection's granted scopes before dispatch. The provider enforces them. In upstream's words:
  "Provider-reported scopes for display only. Upstream APIs enforce credential permissions" (`src/core/types.ts:427`, `:452`).
- **Granularity:** `operationType` describes the action's *most powerful valid input*. A `write` action may have
  harmless inputs too, and it says nothing about which resource is touched. Resource identity lives only in `input`
  (for example `owner`/`repo` in `src/providers/github/actions.ts:28`).

## 2. Connections and their identity

`ConnectionSummary` (`src/connection-service.ts:46-64`): `id`, `service`, `connectionName`, `authType`
(`… | "marketplace"`), `configured`, `status` (`active` / `reauth_required`), `virtual`, `default`, `profile`, upstream
`scope`, `oauthAuthorizationId`, and `marketplace` / `saas` references. `/v1/apps` serializes it as `id`,
`providerAccountId`, `alias`, `accountLabel`, `scopes`, upstream `scope` and related fields
(`src/server/api/runtime-api.ts:75-90`, `:155-`).

- **`id`** is a random UUID minted on insert (`src/server/storage/connection-store.ts:123-132`). Replacing the credential
  under the same `(service, connection_name)` keeps the `id` and changes only `revision` and `value` (`:124-125`). The
  stable id therefore does **not** pin the account or the credential. Upstream says so for its dispatch hook: "These IDs
  identify the resolved connection; they do not attest a credential revision or fence authorization changes"
  (`docs/provider-http-dispatch.md:75-76`).
- **`connectionName`** is unique per service across scopes (`docs/scopes.md:77`). The `/v1` endpoints generate it at
  random, or the admin chooses it (`docs/scopes.md:22-24`). The caller *selects* a connection by alias or id, and the
  gateway resolves it inside the token's upstream `scope` (`src/execution-target.ts:37-60`). It authorizes twice: before
  credential refresh and again on the resolved summary (`:39-43`, `:54`, `:60`). A named connection that doesn't exist
  is never silently swapped for another (`docs/runtime-api.md:298-300`).
- **`profile`** (`src/core/types.ts:444-454`): `accountId`, `displayName`, `grantedScopes`. The comment calls it "Stable
  provider account identity safe to show in local APIs and MCP" (`src/core/types.ts:308`). How it is derived
  (`src/connection-service.ts:1003-1059`):
  - `accountId` = validator-returned `profile.accountId`, else legacy metadata, else the previous profile, else
    **non-secret credential field values entered by the admin** (`service:key:value…`), else `<service>:<authType>`.
  - `displayName` follows a similar fallback chain, ending in `"<Provider> API Key"` or `"<Provider> Credential"`.
  - The gateway records `providerAccountVerified` in credential metadata only when the validator returned an account id
    (`:966-972`). Only then does it store `provider_account_id` (`src/server/storage/connection-store.ts:138-140`). That
    flag is **not** part of `ConnectionSummary`, so a consumer of the public API can't tell a verified account id from
    a fallback.
  - `grantedScopes` is "for display only" (`src/core/types.ts:452`).
- **Upstream `scope`** on a connection is fixed when the connect request starts. It is stored with the OAuth state, "so
  a callback cannot choose it" (`docs/scopes.md:10-12`). Connections from another scope behave as though they don't
  exist (`docs/scopes.md:19-20`).

## 3. Runtime-token policy

### Persistent runtime tokens

Table `runtime_tokens` (`migrations/postgresql/0010_runtime.sql:23-33`, plus `0011` `allowed_connections`, `0016`
`allowed_triggers`, `0023` `scope`, `0024` `allow_connect`). Record shape: `src/server/storage/runtime-token-service.ts:6-21`.

- The token is `oct_` plus 32 random bytes, stored as a SHA-256 hash (`runtime-token-service.ts:87-92`, `:159-161`).
  The bearer is resolved to a `RuntimeGrant {tokenId, allowed*, blocked*, scope, allowConnect}` by hash lookup
  (`:119-140`). The **token id is derived from the credential that made the call**, which fits our **Runtime**
  definition.
- Upstream `scope` is immutable: "Fixed for the life of the token; rotate the token to change it"
  (`runtime-token-service.ts:61-63`; `docs/scopes.md:8-9`). `TokenPolicy.scope` is "Set from the stored runtime token,
  never from a request" (`src/core/action-policy.ts:52-53`).
- The policy lists **can be changed** by the admin through `PUT /api/runtime-tokens/:id` (`runtime-token-service.ts:114-117`;
  `src/server/api/policy-routes.ts:56`). Tokens have **no expiry column**, only `revoked_at` and best-effort
  `last_used_at` (`0010_runtime.sql:30-32`; `runtime-token-service.ts:146-156`).
- Runtime tokens, JWTs and OAuth tokens never grant admin access (`docs/configuration.md:92-98`).

### Evaluation (`src/core/action-policy.ts`)

- Layers: `deployment` (env `OOMOL_CONNECT_{ALLOWED,BLOCKED}_{ACTIONS,PROXIES,TRIGGERS}`, `docs/configuration.md:36-40`),
  `runtime` (stored `runtime_policy`, admin `PUT /api/runtime-policy`, `policy-routes.ts:82-84`), and `token`
  (`action-policy.ts:99-119`).
- Actions: any block match in any layer denies. Then every layer with a **non-empty** allowlist must match. An empty
  allowlist doesn't restrict (`:121-152`). Patterns are `*`, `<prefix>.*` or exact (`:349-358`). Nothing matches on
  `operationType`, provider scopes or input.
- Proxy: deployment and runtime layers, plus a token `allowedProxies` that **denies when empty** (`:154-198`;
  `docs/runtime-api.md:25-27`, `:657-667`).
- Connections: if the upstream `scope` doesn't match, the connection is denied before the allowlist is considered. An
  empty `allowedConnections` means any connection within scope; a non-empty one is an exact stable-id allowlist
  (`:239-268`; `docs/runtime-api.md:29-38`). No-auth connections skip the grant (`src/execution-target.ts:40`).
- Each decision carries `checks: [{source, outcome, rule}]` (`:15-28`), and the run log records it (below).

### Other caller identities

- **JWT:** `verifyRuntimeJwt` returns a boolean only and attaches no grant (`src/server/api/auth.ts:387-389`). Upstream
  doesn't "map JWT claims to action and proxy policy" (`docs/configuration.md:176-178`). A JWT caller therefore has no
  token id and no upstream `scope`. It sees only unscoped connections (`docs/scopes.md:14-16`).
- **Built-in OAuth 2.1 server:** an access token resolves to the policy of its *backing* runtime token
  (`src/server/oauth/token-endpoint.ts:411-444`).
- **Static bootstrap `runtimeToken`:** no stored grant, so it is unrestricted within the unscoped partition
  (`docs/runtime-api.md:36-38`).

## 4. Per-call request data and what is recorded

- `POST /v1/actions/:actionId`: body `input` and `redactInputPaths`; connection via `alias` / `connectionName` (query,
  body or `x-oo-connector-alias`) or `x-oo-connector-app-id`; optional `Idempotency-Key`
  (`src/server/api/runtime-execution-routes.ts:103-198`; `docs/runtime-api.md:353-388`). MCP `execute_action` takes
  `actionId`, `connectionName`, `input` and `redactInputPaths`, with no idempotency key (`docs/runtime-api.md:274-324`, `:554-556`).
- Input is validated against `inputSchema` before credentials are resolved (`docs/runtime-api.md:322-324`).
- **Canonical request identity already exists:** for idempotency, upstream hashes `{actionId, connectionName,
  connectionId, canonicalized input (sorted keys, depth ≤ 100), runtimeTokenId}` with SHA-256
  (`src/server/actions/action-idempotency.ts:25-32`, `:64-74`, `:87-101`). The connection fields here are the caller's
  *selectors*, not the resolved connection (`runtime-execution-routes.ts:181-187`).
- **Run log** (`src/server/storage/runtime-store.ts:11-31`; written in `src/server/actions/action-runner.ts:226-245`):
  `executionId`, `service`, `actionId`, `caller` (`http` / `mcp` / `web`, "not an end-user identity",
  `docs/runtime-api.md:713-715`), `connectionId`, `connectionProfile`, `runtimeTokenId`, upstream `scope`, the `policy`
  decision, and redacted `inputSummary` / `outputSummary`. Redaction hides sensitive-looking keys and bearer-like values,
  plus any caller-listed JSON Pointers (`docs/runtime-api.md:483-514`).
- **Proxy:** `POST /v1/proxy/:service` sends `{endpoint, method, query, headers, body}` from the caller
  (`docs/runtime-api.md:620-642`). There is no catalog action and no `operationType`, and "Proxy calls are not recorded
  as runs" (`docs/scopes.md:78`).

## 5. The only pre-dispatch hook

`providerHttpDispatch` (`docs/provider-http-dispatch.md`; `src/core/provider-http-dispatch.ts:1-65`) lets an embedding
host admit or deny each provider **HTTP attempt**.

- **What the hook sees:** the context is runtime-owned (`operation`, `service`, `actionId`, `executionId`, resolved
  `connectionId` and stored `connectionName`) and "Never populate[d] … from action input or HTTP headers" (`:4-13`).
  Credentials, profile, URL paths, headers and bodies are absent (`docs/provider-http-dispatch.md:63-67`).
- **What it lacks:** it carries no runtime token id, no upstream `scope` and no input. Coverage is incomplete too: SDK
  transports, WebSockets, IMAP/SMTP, and SaaS or Marketplace execution bypass it (`docs/provider-http-dispatch.md:109-114`).
- **How denial and retries behave:** a denial becomes `rate_limited` / HTTP 429 (`:33-37`). An action may make several
  HTTP attempts, so "A rejected HTTP attempt does not establish that an entire action is safe to retry" (`:45-48`).
- **Verdict:** usable as defense in depth, but not as the main Authorization point. That point belongs at the action
  boundary, where the token id and input are known (`src/server/actions/action-runner.ts:115-130`).

## Implications for #7 (Scope and permission model)

- **Key a Scope on** Integration, Runtime (persistent token id), action `id` (exact, or a `<service>.*` family), and
  resolved connection `id`. Treat upstream `scope` as a Tenant/Runtime partition check, not a Scope dimension a caller
  can name.
- **Read vs write:** upstream offers only `operationType`, and it is unenforced and per action. A Read Grant should
  name action ids (or use a family pattern restricted to `operationType: read` *at Grant time*), never "any read".
  A custom MCP action's `read` comes from the remote server's annotations, so it shouldn't loosen anything unless an
  admin has marked that server as trusted.
  A change to an action's catalog `operationType` should count as a Scope change.
- **Scope change** should include: a different resolved connection `id`; a change in connection `profile.accountId`
  (the id survives credential replacement); token policy edits; and a catalog change to the action's `operationType`
  or `requiredScopes`.
- **Exact-Action Grant digest:** reuse upstream's canonicalization approach (sorted keys, depth bound), but hash the
  *resolved* connection id and the token id, not the caller's alias.
- **Proxy** needs its own rule, either default-deny under approval or treated as `destructive`. Action metadata
  can't classify it.
- **JWT callers** don't identify a Runtime. The adapter should require persistent runtime tokens (or OAuth tokens
  backed by one).

## Trust

"Gateway" means Open Connector derives or stores the value itself. A caller cannot set it per request. "Caller" means
the agent or Runtime supplies it per request. "Hint" marks declared metadata that nothing enforces.

| Field                                             | Controlled by                                         | Enforced upstream?                                   | Safe to show a Reviewer?                                                         |
| ------------------------------------------------- | ----------------------------------------------------- | ---------------------------------------------------- | -------------------------------------------------------------------------------- |
| Action `id`, `service`, `name`                    | Gateway (catalog); caller picks which one             | Yes: policy matches on `id`                          | Yes                                                                              |
| Action `description`                              | Gateway (catalog); remote server for custom MCP       | No                                                   | Yes for built-ins; for custom MCP, mark as third-party text                      |
| `operationType`                                   | Gateway-declared **hint**; remote annotation for custom MCP | **No** ("not … an authorization rule")         | Yes, labelled as declared effect; can only make a request stricter               |
| `requiredScopes`, `providerPermissions`           | Gateway-declared **hint** (catalog)                   | No (the provider enforces)                           | Yes, as declared provider permissions                                            |
| `inputSchema` / `outputSchema`                    | Gateway (catalog)                                     | Input validated against schema                       | Not needed; field labels at most                                                 |
| `execution` flags                                 | Gateway (runtime-computed)                            | n/a                                                  | Not needed                                                                       |
| Connection `id`                                   | Gateway (UUID; resolved from caller selector)         | Yes: `allowedConnections`, scope check               | Yes (opaque); doesn't pin account or credential                                  |
| Connection `connectionName` / alias (resolved)    | Gateway-stored; caller selects                        | Via id                                               | Yes                                                                              |
| Connection `authType`, `status`, `source`         | Gateway                                               | n/a                                                  | Yes                                                                              |
| `profile.accountId`, `profile.displayName`        | Gateway; provider-verified only when a validator returned an identity, else admin-entered or placeholder | No | Yes, as account label; don't key on it unless verified (flag isn't exposed) |
| `profile.grantedScopes`                           | Provider-reported, "display only"                     | No                                                   | Yes, as informational                                                            |
| Upstream `scope` (token / connection / run)       | Gateway (admin at token creation; immutable)          | Yes: isolation                                       | Not useful to a Reviewer; use for Tenant partition                               |
| Runtime token `id`                                | Gateway (derived from the bearer credential)          | Yes                                                  | Show the Runtime name instead                                                    |
| Runtime token `name`                              | Gateway (admin label)                                 | n/a                                                  | Yes                                                                              |
| Token `allowed*/blocked*` lists, `allowConnect`   | Gateway (admin; mutable; no expiry)                   | Yes                                                  | Not needed; changes should invalidate Grants                                     |
| Deployment / runtime policy lists                 | Gateway (env / admin)                                 | Yes                                                  | Not needed                                                                       |
| Policy decision `checks`                          | Gateway                                               | n/a (result)                                         | Audit only                                                                       |
| `executionId`, run `startedAt`/`completedAt`, `ok` | Gateway                                              | n/a                                                  | Audit only                                                                       |
| `caller` (`http`/`mcp`/`web`)                     | Gateway (entry point, not identity)                   | n/a                                                  | No                                                                               |
| Action `input`                                    | **Caller**                                            | Schema validation only                               | **No** raw input; bind by digest; show only trusted-field-derived summaries      |
| Requested `alias` / `connectionName` / `x-oo-connector-app-id` | **Caller**                               | Resolved and authorized server-side                  | Show the *resolved* connection, not the request                                  |
| `redactInputPaths`                                | **Caller**                                            | Affects run log only                                 | No                                                                               |
| `Idempotency-Key`                                 | **Caller**                                            | Replay protection (24 h, per scope)                  | No                                                                               |
| Proxy `endpoint`, `method`, `query`, `headers`, `body` | **Caller**                                       | Only service-level proxy policy                      | No; proxy has no action metadata to show                                         |
| JWT claims                                        | External IdP                                          | Signature/iss/aud/exp only; not mapped to policy     | No; JWT callers carry no Runtime identity upstream                               |
