import assert from "node:assert/strict";
import { after, afterEach, before, beforeEach, describe, it, mock } from "node:test";
import { setImmediate as turn } from "node:timers/promises";
import { createOpenApprovalAdapter, type OpenApprovalAdapter } from "../src/adapter.ts";
import type { RunCompletion } from "../src/hook-types.ts";
import { completion, context } from "./fixtures.ts";
import { authorized, problem, startStub, type Stub, type StubReply } from "./stub.ts";

const authorizationId = "11111111-1111-4111-8111-111111111111";

describe("Outcomes", () => {
  let stub: Stub;
  let adapter: OpenApprovalAdapter;
  let warnings: string[];
  before(async () => {
    stub = await startStub();
  });
  after(() => stub.close());
  beforeEach(() => {
    stub.requests.length = 0;
    stub.answer(() => authorized());
    warnings = [];
    adapter = createOpenApprovalAdapter({
      url: stub.url,
      token: "t",
      logger: { warn: (_fields, message) => warnings.push(message) },
    });
  });
  afterEach(() => {
    adapter.close();
    mock.timers.reset();
  });

  const reports = () => stub.requests.filter((request) => request.path.endsWith("/outcome"));

  /** Authorizes the fixture's call, then tells the adapter how it ended. */
  async function run(ended: Partial<RunCompletion>, reply: StubReply = authorized()): Promise<void> {
    stub.answer(() => reply);
    await adapter.authorizeAction(context());
    stub.answer(() => ({ status: 200, body: { id: authorizationId, outcome: "executed" } }));
    await adapter.onResult(completion(ended));
  }

  it("reports a write that ran as executed, keyed by the execution id with an :outcome suffix", async () => {
    await run({});

    assert.equal(reports().length, 1);
    const [report] = reports();
    assert.equal(report?.path, `/v1/authorizations/${authorizationId}/outcome`);
    assert.equal(report?.headers["idempotency-key"], "33333333-3333-4333-8333-333333333333:outcome");
    assert.equal(report?.headers.authorization, "Bearer t");
    assert.deepEqual(report?.body, { outcome: "executed" });
  });

  it("maps how a run ended to an Outcome: a failure after dispatch may still have written", async () => {
    const provider = (status?: number) => ({
      ok: false,
      error: { code: "provider_error", details: status === undefined ? undefined : { status } },
    });
    const cases: [Partial<RunCompletion>, string][] = [
      [{ dispatched: false, result: { ok: false, error: { code: "execution_cancelled" } } }, "not-executed"],
      // Open Connector raises its own 4xx too, e.g. 413 for a provider's answer too large to read.
      [{ result: provider(404) }, "unknown"],
      [{ result: provider(413) }, "unknown"],
      [{ result: provider(500) }, "unknown"],
      [{ result: provider(503) }, "unknown"],
      [{ result: provider() }, "unknown"],
      [{ result: { ok: false, error: { code: "execution_cancelled" } } }, "unknown"],
      [{ result: { ok: false } }, "unknown"],
    ];

    for (const [ended] of cases) await run(ended);

    assert.deepEqual(
      reports().map((report) => (report.body as { outcome: string }).outcome),
      cases.map(([, outcome]) => outcome),
    );
  });

  it("reports nothing for a read, or for a run it didn't authorize", async () => {
    await run({}, { status: 200, body: { id: authorizationId, grant: { id: "g", shape: "lease", expires_at: "x" } } });
    await adapter.onResult(completion({ context: context({ executionId: "never-authorized" }) }));

    assert.equal(reports().length, 0);
  });

  it("retries a report open-approval couldn't take, with the same key, until it does", async () => {
    mock.timers.enable({ apis: ["setTimeout"] });
    await adapter.authorizeAction(context());
    const queue: StubReply[] = [problem(503, "unavailable"), problem(503, "unavailable"), { status: 200, drop: true }];
    stub.answer(() => queue.shift() ?? { status: 200, body: { id: authorizationId, outcome: "executed" } });

    const reported = adapter.onResult(completion());
    let done = false;
    void reported.then(() => (done = true));
    while (!done) {
      await turn();
      mock.timers.tick(1_000);
    }

    // Two answers per attempt: 503 and its retry, then a drop and its retry.
    assert.equal(reports().length, 4);
    assert.deepEqual(new Set(reports().map((report) => report.headers["idempotency-key"])).size, 1);
  });

  it("reports a write that ends after its Outcome was due, which settles one recorded as unknown", async () => {
    mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.parse("2026-12-15T10:00:00Z") });
    const dueSoon = authorized();
    (dueSoon.body as { outcome_due_by: string }).outcome_due_by = "2026-12-15T10:00:05Z";
    stub.answer(() => dueSoon);
    await adapter.authorizeAction(context());
    mock.timers.tick(60_000);
    // Another write meanwhile.
    stub.answer(() => authorized("44444444-4444-4444-8444-444444444444"));
    await adapter.authorizeAction(context({ executionId: "55555555-5555-4555-8555-555555555555" }));
    stub.answer(() => ({ status: 200, body: { id: authorizationId, outcome: "executed" } }));

    await adapter.onResult(completion());

    assert.equal(reports().length, 1);
    assert.equal(reports()[0]?.path, `/v1/authorizations/${authorizationId}/outcome`);
  });

  it("stops retrying when the claim window ends, and on an answer it can't change", async () => {
    mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.parse("2026-12-15T10:00:00Z") });
    const dueSoon = authorized();
    (dueSoon.body as { outcome_due_by: string }).outcome_due_by = "2026-12-15T10:00:05Z";
    stub.answer(() => dueSoon);
    await adapter.authorizeAction(context());
    stub.answer(() => problem(503, "unavailable"));

    const reported = adapter.onResult(completion());
    let done = false;
    void reported.then(() => (done = true));
    for (let i = 0; i < 100 && !done; i++) {
      await turn();
      mock.timers.tick(500);
    }
    assert.ok(done, "gave up once the window ended");
    const tried = reports().length;
    assert.ok(tried >= 4 && tried <= 8, `${tried} attempts within 5 s`);
    assert.ok(warnings.some((warning) => warning.includes("Outcome")));

    mock.timers.reset();
    stub.answer((request) => (request.path.endsWith("/outcome") ? problem(409, "outcome_reported") : authorized()));
    await adapter.authorizeAction(context());
    await adapter.onResult(completion());
    assert.equal(reports().length, tried + 1, "an Outcome already reported isn't retried");
  });
});
