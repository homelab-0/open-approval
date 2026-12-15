# Open Connector adapter

The adapter implements Open Connector's `authorizeAction` hook and `onResult` callback (see the [patch series](../README.md)) with open-approval's Integration API. Before each action is dispatched, it describes the run as an Invocation, asks open-approval for an Authorization, and gives the agent one of five fixed messages when the Invocation isn't authorized. If open-approval can't answer, nothing is dispatched.

It is TypeScript that Node 24 runs as it is, with no build step and no runtime dependencies.

```ts
import { createOpenApprovalAdapter } from "./src/adapter.ts";

const adapter = createOpenApprovalAdapter({
  url: "http://open-approval:8081", // the Integration API
  token, // the Integration's bearer token
  wait: 20, // seconds to wait for a Decision, 0 to 50
  preview: { "crm.update_contact": ["/contactId", "/fields/email"] },
  logger,
});
// createConnectorRuntime({ authorizeAction: adapter.authorizeAction, onResult: adapter.onResult, ... })
```

It throws at startup on a missing URL or token, a `wait` out of range, or a preview entry that isn't a JSON Pointer.

## The Invocation

- **Runtime:** the id of the runtime token the run was made with. A run without one is refused locally.
- **Connection:** its id and name. The account is the provider's account id, `verified` if the provider reported it. Without an account id, the connection's name stands in for it, unverified.
- **Action:** its id (also the title), description, declared Permission (Open Connector's operation type), and required scopes as declared scopes.
- **Digest:** SHA-256 over the JCS form (RFC 8785) of `{version, integration, runtime, connection, action, resource, input}`. It uses a deep copy of the validated input. `integration` is always `"open-connector"`: open-approval only compares digests within one Integration. `resource` is null. An integer from ±2^53 on can't be told from a rounded one, and RFC 8785 forbids a string with a lone surrogate, so both are refused locally (`unsupported_input`).
- **Preview:** only the fields the operator lists for the action, by JSON Pointer. Values are stringified, and there are at most 20 entries of 200 characters. A URL is shown only as its origin, as Open Connector's run log keeps it, and is judged as the URL parser reads it (leading spaces, tabs and backslashes included). One that looks like a URL but doesn't parse isn't shown. A field is never shown if its name looks like a secret, or if its value is or holds one (a URL with userinfo or a secret in its query included), by Open Connector's own run-log redaction patterns. This holds even when the operator listed it.

## Calls to open-approval

- **Key:** each Authorization's Idempotency-Key is the run's `executionId`, so every call is authorized afresh. Open Connector itself replays a call that succeeded, without asking again. An Outcome report's key is `<executionId>:outcome`.
- **Timeouts:** each Authorization has a deadline of `wait` + 5 s, the retry included, and a 2 s connect timeout per attempt. It stops when the run is cancelled.
- **Retry:** one immediate retry, with the same key, after a network error or a 503. Nothing else is retried.
- **Circuit breaker:** after 5 Authorizations in a row fail (no answer, or a 5xx), the adapter answers `approval_unavailable` at once for 10 s.
- **Caching:** none. The only state the adapter holds is the Authorization of each write until its Outcome is reported.

## What the agent is told

| Code | When |
|---|---|
| `approval_pending` | Approval was requested: where, until when, and to retry the identical Invocation once approved. |
| `approval_denied` | A Reviewer denied it: not to retry before `denied_until`. |
| `outcome_unsettled` | An earlier identical Invocation may have run: to have it checked and settled at the request's page. |
| `not_permitted` | Every Policy and identity refusal, `too_many_pending`, and the local refusals. |
| `approval_unavailable` | open-approval couldn't answer, or answered something the adapter can't act on (logged). |

## Outcomes

For each write it authorized, `onResult` reports an Outcome:

- `executed` when the executor succeeded;
- `not-executed` when the run ended before it was dispatched;
- `unknown` for any failure after dispatch, whatever its error: a provider's 4xx can come after it wrote, so it isn't proof that nothing ran.

A report open-approval refuses, other than a 409 for one already settled, is logged and dropped.

It retries while open-approval can't take the report, backing off from 1 s to 30 s, until the Authorization's `outcome_due_by`. A run that ends later still reports once: a definitive Outcome settles one open-approval recorded as `unknown`. A write is forgotten a day after its Outcome was due.

## Tests

```sh
npm ci
npm run typecheck
npm test
```

The tests run with node:test, against a stub of the Integration API on a local port. CI also type-checks the hooks against a patched Open Connector checkout (`upstream-check/run.sh <checkout>`).
