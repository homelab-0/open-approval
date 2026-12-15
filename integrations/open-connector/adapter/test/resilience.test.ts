import assert from "node:assert/strict";
import { after, afterEach, before, beforeEach, describe, it, mock } from "node:test";
import { connect } from "node:net";
import { setImmediate as turn } from "node:timers/promises";
import { createOpenApprovalAdapter, type OpenApprovalAdapter } from "../src/adapter.ts";
import { context } from "./fixtures.ts";
import { authorized, problem, startStub, type Stub, type StubReply } from "./stub.ts";

const unavailable = {
  allowed: false,
  code: "approval_unavailable",
  message: "The approval service is unavailable, so nothing was done. Try again later.",
  kind: "unavailable",
};

/** Answers in turn, then authorizes. */
function inTurn(stub: Stub, replies: StubReply[]): void {
  const queue = [...replies];
  stub.answer(() => queue.shift() ?? authorized());
}

async function until(condition: () => boolean): Promise<void> {
  while (!condition()) await turn();
}

/** Whether connecting to the address fails within half a second rather than hanging. */
function refusedAtOnce(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect(port, host);
    const done = (refused: boolean): void => {
      clearTimeout(timer);
      socket.destroy();
      resolve(refused);
    };
    const timer = setTimeout(() => done(false), 500);
    socket.once("error", () => done(true));
    socket.once("connect", () => done(false));
  });
}

describe("calls to open-approval", () => {
  let stub: Stub;
  let adapter: OpenApprovalAdapter;
  before(async () => {
    stub = await startStub();
  });
  after(() => stub.close());
  beforeEach(() => {
    stub.requests.length = 0;
    stub.answer(() => authorized());
    adapter = createOpenApprovalAdapter({ url: stub.url, token: "t", wait: 2 });
  });
  afterEach(() => mock.timers.reset());

  it("give up at wait + 5 s, without a retry", async () => {
    mock.timers.enable({ apis: ["setTimeout"] });
    stub.answer(() => ({ ...authorized(), delayMs: 60_000 }));

    let decision: unknown;
    void adapter.authorizeAction(context()).then((answer) => (decision = answer));
    await until(() => stub.requests.length === 1);
    mock.timers.tick(6_999);
    await turn();
    assert.equal(decision, undefined);
    mock.timers.tick(1);
    await until(() => decision !== undefined);

    assert.deepEqual(decision, unavailable);
    assert.equal(stub.requests.length, 1);
  });

  it("give the retry only what is left of the call's wait + 5 s", async () => {
    mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.parse("2026-12-15T10:00:00Z") });
    inTurn(stub, [{ status: 200, drop: true, delayMs: 6_000 }, { ...authorized(), delayMs: 60_000 }]);

    let decision: unknown;
    void adapter.authorizeAction(context()).then((answer) => (decision = answer));
    await until(() => stub.requests.length === 1);
    mock.timers.tick(6_000);
    await until(() => stub.requests.length === 2);
    mock.timers.tick(999);
    await turn();
    assert.equal(decision, undefined);
    mock.timers.tick(1);
    await until(() => decision !== undefined);

    assert.deepEqual(decision, unavailable);
  });

  it("give up on a connection not made within 2 s, after one retry", async (t) => {
    // TEST-NET-1 never answers, unless this network refuses it at once.
    if (await refusedAtOnce("192.0.2.1", 8081)) return t.skip("this network refuses 192.0.2.1 at once");
    const unreachable = createOpenApprovalAdapter({ url: "http://192.0.2.1:8081", token: "t", wait: 2 });
    const started = Date.now();

    const decision = await unreachable.authorizeAction(context());
    const elapsed = Date.now() - started;

    assert.deepEqual(decision, unavailable);
    assert.ok(elapsed >= 3_900 && elapsed < 6_000, `two 2 s attempts took ${elapsed} ms`);
  });

  it("stop when the run is cancelled, with the signal's reason", async () => {
    const controller = new AbortController();
    stub.answer(() => ({ ...authorized(), delayMs: 1_000 }));

    const decision = adapter.authorizeAction(context({ signal: controller.signal }));
    await until(() => stub.requests.length === 1);
    controller.abort(new Error("run cancelled"));

    await assert.rejects(decision, { message: "run cancelled" });
    assert.equal(stub.requests.length, 1);
  });

  it("retry once, at once and with the same key, after a 503 or a dropped connection", async () => {
    inTurn(stub, [problem(503, "unavailable")]);
    const after503 = await adapter.authorizeAction(context());
    inTurn(stub, [{ status: 200, drop: true }]);
    const afterDrop = await adapter.authorizeAction(context());
    inTurn(stub, [problem(503, "unavailable"), problem(503, "unavailable")]);
    const twice = await adapter.authorizeAction(context());

    assert.deepEqual([after503, afterDrop, twice], [{ allowed: true }, { allowed: true }, unavailable]);
    assert.equal(stub.requests.length, 6);
    const keys = new Set(stub.requests.map((request) => request.headers["idempotency-key"]));
    assert.deepEqual([...keys], ["33333333-3333-4333-8333-333333333333"]);
  });

  it("fail fast for 10 s after 5 calls in a row fail, then ask again", async () => {
    mock.timers.enable({ apis: ["Date"], now: Date.parse("2026-12-15T10:00:00Z") });
    stub.answer(() => problem(503, "unavailable"));
    for (let i = 0; i < 5; i++) assert.deepEqual(await adapter.authorizeAction(context()), unavailable);
    assert.equal(stub.requests.length, 10);

    stub.answer(() => authorized());
    assert.deepEqual(await adapter.authorizeAction(context()), unavailable);
    mock.timers.tick(9_999);
    assert.deepEqual(await adapter.authorizeAction(context()), unavailable);
    assert.equal(stub.requests.length, 10);

    mock.timers.tick(1);
    assert.deepEqual(await adapter.authorizeAction(context()), { allowed: true });
    assert.equal(stub.requests.length, 11);
  });

  it("never retry a 4xx, even one whose answer was cut off", async () => {
    inTurn(stub, [{ ...problem(400, "invalid_request"), truncate: true }]);

    const decision = await adapter.authorizeAction(context());

    assert.deepEqual(decision, unavailable);
    assert.equal(stub.requests.length, 1);
  });

  it("count any 5xx as a failure", async () => {
    stub.answer(() => problem(502, "bad_gateway"));
    for (let i = 0; i < 5; i++) assert.deepEqual(await adapter.authorizeAction(context()), unavailable);
    const asked = stub.requests.length;
    stub.answer(() => authorized());

    assert.deepEqual(await adapter.authorizeAction(context()), unavailable);
    assert.equal(stub.requests.length, asked);
  });

  it("count only failures in a row: any answer from open-approval, even a refusal, resets the count", async () => {
    stub.answer(() => problem(503, "unavailable"));
    for (let i = 0; i < 4; i++) await adapter.authorizeAction(context());
    stub.answer(() => problem(403, "no_matching_rule"));
    await adapter.authorizeAction(context());
    stub.answer(() => problem(503, "unavailable"));
    for (let i = 0; i < 4; i++) await adapter.authorizeAction(context());
    stub.answer(() => authorized());

    assert.deepEqual(await adapter.authorizeAction(context()), { allowed: true });
  });
});
