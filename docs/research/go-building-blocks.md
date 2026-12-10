# Which maintained Go building blocks fit open-approval?

Research for [#5](https://github.com/homelab-0/open-approval/issues/5). Checked on 2026-12-09 against each project's repository (releases, recent commits, licence, published security advisories), the Go module proxy, the Go vulnerability database, pkg.go.dev, and the specs. Versions and dates go stale, so re-check them before pinning.

## Answer

| Slot | Pick | Runner-up | Why |
| --- | --- | --- | --- |
| 1. OIDC relying party | `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2` | `github.com/zitadel/oidc/v3` (`pkg/client/rp`) | Small, widely used and has no published advisories. It verifies the ID token and discovery issuer, and `x/oauth2` handles PKCE S256. State, nonce and the verifier stay in our own server-side session. |
| 2a. Server-side sessions | `github.com/alexedwards/scs/v2` + `scs/pgxstore` | A small hand-written `sessions` table on pgx | Postgres store on the same pgx pool. It has `RenewToken` against session fixation, idle and absolute timeouts, and `HashTokenInStore`. |
| 2b. CSRF for browser form posts | Standard library `net/http.CrossOriginProtection` (Go 1.25+), plus a `SameSite=Lax` session cookie | A per-session synchronizer token stored in scs (or `justinas/nosurf`) | No tokens to plumb through templates. The Go vulnerability DB now tells `gorilla/csrf` users to move to it, because GO-2025-3884 is unfixed in `gorilla/csrf`. |
| 3a. Postgres driver | `github.com/jackc/pgx/v5` (≥ v5.13.0) | None worth having (`lib/pq` is the legacy choice) | The de facto Postgres driver, with a native pool. Every SQL-injection advisory affects only the non-default simple protocol. |
| 3b. Query layer | `sqlc` (pgx/v5 output) | Hand-written queries with pgx `CollectRows`/`RowToStructByName` | Plain SQL in, typed Go out. A conditional `UPDATE … RETURNING` becomes a `:one` method that returns `pgx.ErrNoRows` when the Grant is already spent. |
| 3c. Migrations | `github.com/pressly/goose/v3` | `github.com/golang-migrate/migrate/v4` | Embedded SQL files, one transaction per migration by default, and a Postgres advisory lock so concurrent replicas don't race. golang-migrate instead leaves a "dirty" state that someone must fix by hand. |
| 4. JSON canonicalization (RFC 8785) | `github.com/gowebpki/jcs` v1.0.2 | `github.com/cyberphone/json-canonicalization` (the RFC author's reference code, not a versioned module) | Apache-2.0 port of the reference implementation. Sept 2026 fixes closed the RFC MUST gaps, and it rejects duplicate keys, lone surrogates and invalid UTF-8. The app must still reject integers above 2^53. |
| 5. OpenAPI-first HTTP layer | `oapi-codegen` v2.9+ (`std-http-server` + `strict-server`) on stdlib `http.ServeMux` | `ogen` | Generates for plain `net/http`, has the largest user base, and fixes advisories quickly. ogen has built-in validation and no advisories, but it owns routing and JSON. |
| 6. Test OIDC provider (Compose) | Dex (`ghcr.io/dexidp/dex`) with `staticPasswords` | `navikt/mock-oauth2-server` | One Go container with fixed users (two users plus an admin) and stable subjects. It advertises S256 and can enforce PKCE. The mock server suits negative tests better than the demo. |
| 7. Inbox UI | `html/template`, plain forms with POST then 303 redirect; htmx optional | `templ` | Contextual auto-escaping in the standard library, and no JavaScript needed to approve or deny. |

Baseline: target **Go 1.26 or newer**. Go 1.27.5 and 1.26.12 are the two supported releases on [go.dev/dl](https://go.dev/dl/?mode=json), and oapi-codegen v2.9 requires Go 1.26.

---

## 1. OIDC relying party

### Candidates

| | coreos/go-oidc v3 | zitadel/oidc v3 (RP) |
| --- | --- | --- |
| Licence | Apache-2.0 | Apache-2.0 |
| Latest | v3.22.0 (2026-12-03); before that v3.21.0 (Sep), v3.20.0 (Jul) | v3.55.1 (2026-12-08); three releases on 2026-12-08; v4 is in `next` pre-releases |
| Imported by ([pkg.go.dev](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc)) | 2,082 modules | 89 modules for `pkg/client/rp` |
| Repo advisories | none published | [GHSA-j8gq-92xf-382c](https://github.com/zitadel/oidc/security/advisories/GHSA-j8gq-92xf-382c), an authentication bypass in `pkg/oidc`, fixed in v3.47.0 |
| OpenID certification | none claimed | RP certified for the Basic and Config profiles ([README](https://github.com/zitadel/oidc#readme)) |

Sources: `gh release list`, `proxy.golang.org/<module>/@latest`, `gh api repos/<repo>/security-advisories`.

### What each library does, and what the app must still do

**go-oidc + x/oauth2** ([go-oidc docs](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc), [x/oauth2 docs](https://pkg.go.dev/golang.org/x/oauth2)):
- `oidc.NewProvider` performs discovery and returns `IssuerMismatchError` if the discovered `issuer` differs from the configured one.
- `IDTokenVerifier.Verify` checks the signature against the JWKS, restricted to the provider's advertised algorithms by default. It also checks `iss`, `aud` (equal to the client ID) and `exp`, following [OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation). Its documentation says: *"Verify does NOT do nonce validation, which is the caller's responsibility."*
- `oauth2.GenerateVerifier()` returns 32 random octets, as [RFC 7636 §7.1](https://www.rfc-editor.org/rfc/rfc7636#section-7.1) recommends. `S256ChallengeOption` and `VerifierOption` add the challenge and the verifier. `oidc.Nonce(n)` adds the nonce.
- The app stores state, nonce and the PKCE verifier itself. They belong in the pre-login scs session (slot 2), which keeps them server-side and tied to the user agent.

**zitadel/oidc RP** ([rp docs](https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/client/rp)):
- `NewRelyingPartyOIDC` runs discovery and rejects an issuer mismatch. `WithPKCE` and `WithPKCEFromDiscovery` generate the challenge and keep the verifier in a `securecookie` cookie (SameSite=Lax by default). `CodeExchangeHandler` checks the state cookie, and `WithNonce` verifies the nonce.
- It does more for the app, but stores state and the verifier in encrypted cookies rather than in our Postgres session. It also covers much more than we need (an OP, DPoP key binding, token exchange), and its README lists RFC 9207 support on the RP side as "not yet".

Neither library processes the [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) `iss` authorization-response parameter on the RP side. A grep of both modules found it only in zitadel's OP and discovery types.

### RFC 9700 checklist

[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) requirements that apply to a confidential, server-side web client:

| RFC 9700 point | Who covers it |
| --- | --- |
| §2.1.1: use PKCE (RECOMMENDED for confidential clients). S256 is the only acceptable method (§2.1.1; [RFC 7636 §4.2](https://www.rfc-editor.org/rfc/rfc7636#section-4.2): "If the client is capable of using S256, it MUST use S256") | Library: `x/oauth2` S256 helpers. **App:** always send them, generate one verifier per login, and refuse an IdP whose `code_challenge_methods_supported` lacks `S256`. |
| §2.1: prevent CSRF on the redirect endpoint (PKCE, the nonce, or a one-time `state` bound to the user agent) | **App:** create `state` and `nonce` per login, store them in the session, compare them on callback and delete them after use. |
| §2.1.1 / §4.5.3.2: the nonce must be checked against the ID token from the token endpoint, and no token may be used until that check passes | **App** with go-oidc (`idToken.Nonce == session nonce`). Library with zitadel (`WithNonce`). |
| [OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation): `iss`, `aud`, signature, `alg`, `exp` | Library (both). **App:** never set `SkipIssuerCheck`, `SkipClientIDCheck` or `InsecureSkipSignatureCheck`. Check `auth_time` if `max_age` is sent. |
| §2.1 / §4.4: mix-up defence, REQUIRED when the client can talk to more than one authorization server | **App.** For the MVP (one configured issuer), pin a single issuer. If multiple IdPs come later, give each its own redirect URI (§4.4.2.2), or check the RFC 9207 `iss` against the issuer stored in the session. |
| §2.1: no open redirectors | **App:** the post-login "return to" value must be a local path validated against an allowlist. An approval link opens the request page, never an arbitrary URL. |
| §4.2.4: Referer leakage from the redirect page | **App:** send `Referrer-Policy: no-referrer` and load no third-party resources on the callback page. |
| §2.1.2 / §2.4: no implicit grant and no ROPC | **App:** use `response_type=code` only. |
| §2.5: client authentication, asymmetric preferred | Both libraries support `client_secret`. zitadel also has `private_key_jwt` (`WithJWTProfile`). go-oidc needs a custom `oauth2` exchange option for it. |
| §2.6: use AS metadata (discovery) | Library (both). |
| Exact redirect-URI matching, PKCE downgrade protection, one-time codes (§2.1, §2.1.1, §4.2.4) | The authorization server, not us. The demo IdP should be configured to enforce them (slot 6). |
| [OIDC Core §5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability): only `iss` + `sub` identify a user stably | **App:** key Person by the verified `(iss, sub)` pair, as [GLOSSARY](../../GLOSSARY.md) "Person" already requires. Never key it by email. |
| §2.2 sender-constrained tokens, §2.3 audience restriction | Mostly not applicable: the service uses the ID token only to log in and does not call APIs with the access token. Discard the tokens after login. |

**Recommendation:** go-oidc + x/oauth2. The handful of checks it leaves to the app (state, nonce, verifier storage, return-URL allowlist) fit in one roughly 150-line login handler with tests. Keeping them in our own Postgres-backed session is more auditable than zitadel's cookies. **Runner-up:** zitadel/oidc RP. It has a certified RP and does more for us, but has a larger surface, a fast release cadence with v4 pending, and a 2026 authentication-bypass advisory.

## 2. Sessions and CSRF

### Sessions: `alexedwards/scs/v2` + `pgxstore`

- MIT. scs v2.9.0 was tagged in 2025, and main has fixes from Nov 2026 (`SetDeadline` expiry), so the project is maintained but releases rarely. `pgxstore` is versioned only as a pseudo-version (commit 2026-11-19). Imported by 2,610 modules (scs/v2) and 78 (pgxstore) on pkg.go.dev. No published advisories, and no entries in the Go vulnerability DB.
- Relevant API ([docs](https://pkg.go.dev/github.com/alexedwards/scs/v2)):
  - `RenewToken`: call it at login and logout. Its documentation cites OWASP on session fixation.
  - `Lifetime`: absolute expiry, default 24h.
  - `IdleTimeout`: off by default; set it.
  - `HashTokenInStore`: set it, so a database read does not expose live session tokens.
  - `Cookie.Secure` defaults to **false**: set it to true. `HttpOnly` and `SameSite=Lax` are already the defaults.
  - `Destroy` and `Iterate` support logout and revoking a session.
- `pgxstore` takes a `*pgxpool.Pool` and needs one table: `sessions(token TEXT PRIMARY KEY, data BYTEA, expiry TIMESTAMPTZ)` plus an index on expiry. That table goes into our goose migrations.
- Runner-up: a hand-written `sessions` table on pgx with a `person_id` foreign key. It needs more code, but "revoke all of this Person's sessions" becomes one `DELETE`. gorilla/sessions (last push Aug 2024) with the third-party `antonlindstrom/pgstore` (last push Mar 2024) is less maintained and cookie-first, so it is not recommended.

### CSRF: `net/http.CrossOriginProtection`

- It was added in Go 1.25 ([release notes](https://go.dev/doc/go1.25#nethttppkgnethttp), proposal [golang/go#73626](https://github.com/golang/go/issues/73626)). It rejects non-safe cross-origin browser requests using `Sec-Fetch-Site`, falling back to comparing the `Origin` host against `Host`. GET, HEAD and OPTIONS always pass ([docs](https://pkg.go.dev/net/http#CrossOriginProtection)).
- Caveat from its documentation: *"Requests without Sec-Fetch-Site or Origin headers are currently assumed to be either same-origin or non-browser requests, and are allowed."* Pair it with a `SameSite=Lax` session cookie (the scs default). Also, never change state on GET: approval links must open a page with a POST form (map Notes: "Visiting a link never approves anything").
- Apply it only to the cookie-authenticated browser routes. The machine API that Integrations call authenticates with service credentials, not cookies, so it does not need the check.
- `gorilla/csrf` is ruled out. [GO-2025-3884](https://pkg.go.dev/vuln/GO-2025-3884) (CVE-2025-47909, TrustedOrigins also trusts plain-HTTP origins) affects v1.7.3, the latest version, and has no fix. The advisory itself says *"Applications should migrate to net/http.CrossOriginProtection"*, and the last commit was in Jan 2025. `filippo.io/csrf` (and `filippo.io/csrf/gorilla`) is the backport for Go versions before 1.25, which we don't need.
- Runner-up / defence in depth: a random per-session token kept in scs and placed in a hidden form field, compared in constant time. That is about 20 lines. `justinas/nosurf` v1.2.0 (May 2025, MIT; [GO-2025-3683](https://pkg.go.dev/vuln/GO-2025-3683) fixed in 1.2.0) is the packaged alternative.

## 3. Postgres driver, query layer, migrations

### Driver: `jackc/pgx/v5`

- MIT. v5.13.0 was tagged 2026-11-11 (the module proxy has it, though the GitHub "Latest" release still shows v5.11.0). Very active.
- Advisories to stay ahead of ([repo advisories](https://github.com/jackc/pgx/security/advisories)):
  - [GHSA-j38q-h3ph-jjpq](https://github.com/jackc/pgx/security/advisories/GHSA-j38q-h3ph-jjpq) and [GHSA-j88v-2chj-qfwx](https://github.com/jackc/pgx/security/advisories/GHSA-j88v-2chj-qfwx) (SQL injection) affect only the **non-default simple protocol**.
  - [GHSA-95fj-3fxw-g62g](https://github.com/jackc/pgx/security/advisories/GHSA-95fj-3fxw-g62g): `require_auth` could be skipped. Fixed in 5.12.0.
  - [GHSA-w9rp-vfrh-q8vv](https://github.com/jackc/pgx/security/advisories/GHSA-w9rp-vfrh-q8vv): a panic. Fixed in 5.13.0.

  Rule: pin **≥ v5.13.0** and never set `QueryExecModeSimpleProtocol`.
- `pgx/v5/stdlib` provides the `*sql.DB` that goose needs, so one driver covers everything.

### Query layer: `sqlc`

- MIT. v1.31.1 (Apr 2026). Commits are steady through Dec 2026 (Go 1.27 upgrade and parser bumps on 2026-12-07 and 2026-12-09). Generates for `sql_package: pgx/v5` ([config docs](https://docs.sqlc.dev/en/latest/reference/config.html)). It parses real Postgres SQL, so `FOR UPDATE SKIP LOCKED`, `RETURNING` and `ON CONFLICT` pass through unchanged. Annotations include `:one`, `:many`, `:execrows` and `:batch*` ([docs](https://docs.sqlc.dev/en/latest/reference/query-annotations.html)).
- Runner-up: hand-written pgx queries. That is fine at this size, but loses compile-time checking of SQL against the schema.

### Atomic one-time consumption

Use a **conditional UPDATE**, not a read-then-write:

```sql
-- name: ConsumeOneTimeGrant :one
UPDATE grants
SET    consumed_at = now(), consumed_by = @authorization_id
WHERE  id = @grant_id
  AND  runtime_id = @runtime_id
  AND  kind = 'one_time'
  AND  consumed_at IS NULL
  AND  revoked_at IS NULL
  AND  expires_at > now()
  AND  invocation_digest = @invocation_digest
RETURNING id;
```

sqlc turns this into a method that returns `pgx.ErrNoRows` when nothing matched, which means deny. Under Read Committed, a second concurrent consumer blocks on the row lock. When the first commits, the second re-evaluates its `WHERE` clause against the new row version ([PostgreSQL 19 docs, §13.2.1](https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED)). It then sees `consumed_at` set, matches zero rows and is denied, so exactly one wins. Write the audit row in the same pgx transaction (`queries.WithTx(tx)`). This is the pattern the "concurrent consumption" acceptance test should exercise.

`SELECT … FOR UPDATE SKIP LOCKED` is the right tool for **queue-shaped** work, not for consuming a specific Grant. Examples are a Channel-notification outbox and an expiry or reconciliation sweeper run by several replicas. The Postgres docs say SKIP LOCKED *"provides an inconsistent view of the data, so this is not suitable for general purpose work, but can be used to avoid lock contention with multiple consumers accessing a queue-like table"* ([SELECT, The Locking Clause](https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE)). In sqlc it is just a `:many` query run inside a transaction.

Idempotent retries follow the same idea: `INSERT … ON CONFLICT (integration_id, idempotency_key) DO NOTHING RETURNING …`, then read the existing row when nothing is returned.

### Migrations: `pressly/goose/v3`

- MIT. v3.30.2 (2026-11-25), active.
- Takes an `embed.FS` (`NewProvider(dialect, db, fsys)`). Runs each migration in a transaction by default, with `-- +goose NO TRANSACTION` to opt out ([README](https://github.com/pressly/goose#readme)). Supports Go-function migrations. `lock.NewPostgresSessionLocker` takes a Postgres advisory lock, so Helm replicas starting at once don't race ([docs](https://pkg.go.dev/github.com/pressly/goose/v3/lock)).
- Runner-up: golang-migrate v4.20.1 (MIT, Sep 2026). It is fine, but a failed migration leaves the database "dirty" until someone runs `force` by hand ([FAQ](https://github.com/golang-migrate/migrate/blob/master/FAQ.md)). `jackc/tern` v2 (MIT) is pgx-native but small. Atlas (Apache-2.0 core, v1.4.0) is a declarative schema-diff tool. Its standard binary is distributed under the proprietary Atlas MSA, and the Apache-2.0 "Community Edition" omits features ([atlasgo.io/community-edition](https://atlasgo.io/community-edition)), which is awkward for an open-source product's toolchain.

## 4. JSON canonicalization for invocation digests

[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS) requires I-JSON input: no duplicate property names, valid Unicode, and numbers that fit an IEEE 754 double (§3.1). It serializes like ECMAScript `JSON.stringify` and sorts property names by UTF-16 code units (§3.2.3). §5 requires parsing and validating the input before acting on it.

| | gowebpki/jcs | cyberphone/json-canonicalization | deszhou/jcs |
| --- | --- | --- | --- |
| Licence | Apache-2.0 | Apache-2.0 | Apache-2.0 |
| Versioning | v1.0.0 (2021), v1.0.1 (2023), v1.0.2 (2026-09-21) | no Go module tags (pseudo-version only); Go code sits beside Java, JS, C# and Python | v1 tags, repo created Mar 2026 |
| Imported by (pkg.go.dev) | 153 modules | n/a | 9 modules |
| Notes | Port of the RFC author's reference Go code. Sept 2026 release fixed [#5](https://github.com/gowebpki/jcs/issues/5) (reversed surrogate pairs and invalid UTF-8 passing through, both RFC MUSTs). Nov 2026 added regression tests for invalid input. Ships the RFC test vectors and a fuzz test. | Reference implementation by the RFC author | Too new to rely on |

A local probe of `jcs.Transform` at v1.0.2 (Go 1.27.4; its own tests pass):
- It **rejects** duplicate keys (`Duplicate key: "a"`), lone surrogates (`\ud800`), invalid UTF-8, trailing commas and trailing garbage.
- It **sorts** keys by UTF-16 code units, so `"😀"` (U+1F600) sorts before `"דּ"` (U+FB33), as the RFC requires.
- It **silently rounds** `9007199254740993` to `9007199254740992`. The RFC allows this, since numbers are doubles, but for a digest it means two different invocations can collide.

App rules on top of the library:
1. Parse the invocation into a closed schema first, then canonicalize.
2. Reject any JSON number that is not an exact integer within ±2^53. Large IDs and amounts must be strings (RFC 8785 §3.1 recommends this).
3. Digest the result with `SHA-256(jcs(invocation))`, record the algorithm with the Grant (for example `sha-256/jcs`), and vendor the RFC test vectors into our own tests so a library upgrade can't drift silently.

**Runner-up:** the cyberphone reference code, vendored at a fixed commit. It is maintained by the spec author but not packaged as a versioned Go module. Writing our own canonicalizer for a closed invocation schema is a reasonable fallback if the library ever goes stale, because the number rule above removes the hardest part (ES6 float formatting).

## 5. OpenAPI-first HTTP layer and router

| | oapi-codegen v2 | ogen |
| --- | --- | --- |
| Licence | Apache-2.0 | Apache-2.0 |
| Latest | v2.9.0 (2026-11-21); runtime v1.10.0 (2026-12-05) | v1.27.0 (2026-12-02); roughly weekly releases |
| Output | Types plus server interfaces for `net/http` (`std-http-server`), chi, echo, gin and others. `strict-server` gives typed request and response objects. Validation via `oapi-codegen/nethttp-middleware` (kin-openapi). | Its own static radix router, generated JSON encoding (go-faster/jx) and validation, OpenTelemetry built in. Typed client and server. |
| Advisories | Several in 2026: [GHSA-q4jc-cx6x-3rqw](https://github.com/oapi-codegen/oapi-codegen/security/advisories/GHSA-q4jc-cx6x-3rqw) (a strict server could bind a body that differs from the one middleware validated), plus several code-injection advisories that need an *untrusted spec*. Fixed in v2.8.1/v2.8.2 and included in v2.9.0. | none published |
| Bus factor (top committers) | mromaszewicz 310, jamietanna 198 | tdakkota 1768, ernado 1723 |

**Pick: oapi-codegen** with `std-http-server` + `strict-server`, mounted on the standard library `http.ServeMux` (method and wildcard patterns since Go 1.22).
- Why: it generates for plain `net/http`, so the API, the HTML inbox, the OIDC callback and `CrossOriginProtection` all share one mux with no framework lock-in. It also has the largest user base, and its maintainers publish advisories and fixes promptly.
- Pin generator, runtime and validation middleware to versions that include the v2.8.1 fixes, and upgrade them together, as the [v2.8.1 notes](https://github.com/oapi-codegen/oapi-codegen/releases/tag/v2.8.1) require.
- Set `allow-remote-refs-from: []`, because the spec is ours.
- Validate request bodies in the handler or in middleware that shares the same decode.

**Router:** the standard library `ServeMux`. Runner-up: `go-chi/chi/v5` (MIT, v5.5.0). If chi is used, avoid its `RealIP`/XFF helpers, which had several IP-spoofing advisories in 2026 ([repo advisories](https://github.com/go-chi/chi/security/advisories)), and take client IPs only from a configured trusted proxy.

**Runner-up: ogen.** Choose it if spec-driven validation without reflection matters more than sharing a mux and `encoding/json`. Its generated server is a self-contained `http.Handler`, mountable under `/v1/`.

## 6. Test OIDC provider for the Compose demo

| | Dex | navikt/mock-oauth2-server | Keycloak (dev mode) | zitadel/oidc example OP | oauth2-proxy/mockoidc |
| --- | --- | --- | --- | --- | --- |
| Licence / language | Apache-2.0, Go | MIT, Kotlin/JVM | Apache-2.0, Java | Apache-2.0, Go | MIT, Go |
| Latest | v2.46.1 (2026-10-21); commits daily | 8.0.1 (2026-12-08) | very active | example code in the library repo | no tags; library for Go tests |
| Fixed users | `staticPasswords` with fixed `userID`s | any username typed at an interactive login; claims via JSON config | realm import | in-memory sample users | programmatic |
| PKCE | advertises `code_challenge_methods_supported`; `oauth2.pkce.enforce: true` plus a methods list in [config.yaml.dist](https://github.com/dexidp/dex/blob/master/config.yaml.dist) | `plain` and `S256` | yes | yes | yes |

**Pick: Dex.**
- One small Go container (`ghcr.io/dexidp/dex`) configured by a YAML file. `staticClients` holds the open-approval client.
- `enablePasswordDB` + `staticPasswords` holds exactly the acceptance cast (two users plus an admin, with stable `sub`s).
- Set PKCE to enforced with S256 only, so the demo IdP behaves like a strict one.
- Advisories: [GHSA-7qjx-gp9h-65qj](https://github.com/dexidp/dex/security/advisories/GHSA-7qjx-gp9h-65qj) (token exchange ignored `allowedConnectors`; the Go vulnerability DB records the fix in a March 2026 commit) does not affect a password-DB demo. Use a current release.

**Runner-up: mock-oauth2-server.**
- Fast to start, and it can mint arbitrary claims. That makes it better for **negative acceptance tests** (an unknown `sub`, a different `iss`, a wrong `aud`) than for a demo where people sign in as fixed users.
- The 8.0.0 release has breaking changes ([migration notes](https://github.com/navikt/mock-oauth2-server/blob/master/MIGRATION.md#migrating-to-800)).
- [GHSA-rfv8-fq8f-3hvr](https://github.com/navikt/mock-oauth2-server/security/advisories/GHSA-rfv8-fq8f-3hvr) (SSRF in the debugger) was fixed in 6.0.0.

**Not recommended:**
- Keycloak dev mode works but is a heavy JVM server that needs a realm export to configure.
- The zitadel example OP and mockoidc are code to build, not a ready image.

## 7. Inbox UI (short)

**Pick:** standard library `html/template`, which applies context-aware escaping in HTML, attribute, URL and JS contexts.
- Each decision is a plain `<form method="post">` followed by a 303 redirect, which works with no JavaScript and with `CrossOriginProtection`.
- Add htmx only if partial refreshes are wanted. Note that htmx 4.0 shipped in Aug 2026 as a new major version, with 2.0.x still patched ([releases](https://github.com/bigskysoftware/htmx/releases)), so pick one deliberately.

**Runner-up:** `a-h/templ` (MIT, v0.3.1118). It gives typed, compiled components, but adds a code-generation step and had two XSS advisories in Oct 2026, fixed in v0.3.1100 ([GHSA-94c2-xg24-pwhv](https://github.com/a-h/templ/security/advisories/GHSA-94c2-xg24-pwhv)). It is also mostly a one-maintainer project (a-h: 746 commits, next contributor: 69).

## Method and sources

- Repo metadata, licences, releases and advisories: `gh api repos/<owner>/<repo>`, `gh release list`, `gh api repos/<owner>/<repo>/security-advisories`.
- Latest module versions and tag times: `https://proxy.golang.org/<module>/@latest`.
- Vulnerabilities: `https://vuln.go.dev/index/modules.json` and `https://vuln.go.dev/ID/<id>.json`.
- API facts: `go doc` against the downloaded modules (go-oidc v3.22.0, x/oauth2 v0.38.0, zitadel/oidc v3.55.1, scs v2.9.0 + pgxstore, goose v3.30.2, jcs v1.0.2) and Go 1.27.4's `net/http`.
- Specs: [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207), [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [PostgreSQL 19 docs](https://www.postgresql.org/docs/current/).
