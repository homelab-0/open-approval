import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { createOpenApprovalAdapter, type OpenApprovalAdapter } from "../src/adapter.ts";
import { context } from "./fixtures.ts";
import { problem, startStub, type Stub, type StubReply } from "./stub.ts";

describe("what the agent is told", () => {
  let stub: Stub;
  let adapter: OpenApprovalAdapter;
  let warnings: string[];
  before(async () => {
    stub = await startStub();
  });
  after(() => stub.close());
  beforeEach(() => {
    stub.requests.length = 0;
    warnings = [];
    adapter = createOpenApprovalAdapter({
      url: stub.url,
      token: "t",
      logger: { warn: (fields, message) => warnings.push(`${message} ${JSON.stringify(fields)}`) },
    });
  });

  const answer = async (reply: StubReply) => {
    stub.answer(() => reply);
    return adapter.authorizeAction(context());
  };

  it("approval_pending: where and until when it was requested, and to retry the identical call once approved", async () => {
    const decision = await answer(
      problem(403, "approval_pending", {
        approval_request: {
          id: "44444444-4444-4444-8444-444444444444",
          state: "pending",
          url: "https://approvals.example/requests/44444444-4444-4444-8444-444444444444",
          expires_at: "2026-12-15T13:00:00Z",
        },
      }),
    );

    assert.deepEqual(decision, {
      allowed: false,
      code: "approval_pending",
      message:
        "Approval for this call was requested at https://approvals.example/requests/44444444-4444-4444-8444-444444444444; " +
        "the request expires at 2026-12-15T13:00:00Z. Tell your user. Once it is approved, retry the identical call; " +
        "a call with changed arguments needs a new approval. Don't retry before then, and don't loop.",
      kind: "forbidden",
    });
  });

  it("approval_denied: not to retry before denied_until", async () => {
    const decision = await answer(problem(403, "approval_denied", { denied_until: "2026-12-16T09:00:00Z" }));

    assert.deepEqual(decision, {
      allowed: false,
      code: "approval_denied",
      message: "A reviewer denied this call. Don't retry it before 2026-12-16T09:00:00Z; ask your user what to do.",
      kind: "forbidden",
    });
  });

  it("outcome_unsettled: an earlier identical call may have run, to be settled where open-approval says", async () => {
    const decision = await answer(
      problem(403, "outcome_unsettled", { settle_url: "https://approvals.example/requests/5" }),
    );

    assert.deepEqual(decision, {
      allowed: false,
      code: "outcome_unsettled",
      message:
        "An earlier identical call may already have run. Ask your user to check whether it did and to settle it " +
        "at https://approvals.example/requests/5. Don't retry this call.",
      kind: "conflict",
    });
  });

  it("not_permitted: every policy and identity refusal, and too_many_pending", async () => {
    const codes = ["no_matching_rule", "denied_by_rule", "no_eligible_reviewer", "unknown_runtime", "runtime_disabled"];
    const refusals = [...codes.map((code) => problem(403, code)), problem(429, "too_many_pending")];

    for (const reply of refusals) {
      assert.deepEqual(await answer(reply), {
        allowed: false,
        code: "not_permitted",
        message: "This call is not allowed. Don't retry it.",
        kind: "forbidden",
      });
    }
  });

  it("approval_unavailable, logged and not retried: an answer the adapter can't act on", async () => {
    const replies: StubReply[] = [
      problem(401, "unauthorized"),
      problem(422, "invalid_request"),
      problem(409, "idempotency_conflict"),
      problem(403, "something_new"),
      { status: 200, body: "not an Authorization" },
    ];

    for (const reply of replies) {
      assert.deepEqual(await answer(reply), {
        allowed: false,
        code: "approval_unavailable",
        message: "The approval service is unavailable, so nothing was done. Try again later.",
        kind: "unavailable",
      });
    }
    assert.equal(stub.requests.length, replies.length);
    assert.equal(warnings.length, replies.length);
    assert.match(warnings[0] ?? "", /unauthorized/);
  });
});
