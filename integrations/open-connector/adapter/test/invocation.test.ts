import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { createOpenApprovalAdapter, type OpenApprovalAdapter } from "../src/adapter.ts";
import { context } from "./fixtures.ts";
import { startStub, type Stub } from "./stub.ts";

const notPermitted = {
  allowed: false,
  code: "not_permitted",
  message: "This call is not allowed. Don't retry it.",
  kind: "forbidden",
};

const sentInvocation = (stub: Stub): Record<string, unknown> =>
  (stub.requests.at(-1)?.body as { invocation: Record<string, unknown> }).invocation;

describe("the Invocation", () => {
  let stub: Stub;
  let adapter: OpenApprovalAdapter;
  before(async () => {
    stub = await startStub();
  });
  after(() => stub.close());
  beforeEach(() => {
    stub.requests.length = 0;
    adapter = createOpenApprovalAdapter({ url: stub.url, token: "oa-token", wait: 20 });
  });

  it("asks open-approval once, keyed by the execution id, and allows what it authorizes", async () => {
    const decision = await adapter.authorizeAction(context());

    assert.deepEqual(decision, { allowed: true });
    assert.equal(stub.requests.length, 1);
    const [request] = stub.requests;
    assert.equal(request?.method, "POST");
    assert.equal(request?.path, "/v1/authorizations");
    assert.equal(request?.query.get("wait"), "20");
    assert.equal(request?.headers.authorization, "Bearer oa-token");
    assert.equal(request?.headers["idempotency-key"], "33333333-3333-4333-8333-333333333333");
    assert.deepEqual(request?.body, {
      invocation: {
        // SHA-256 of the JCS form, worked out with gowebpki/jcs.
        digest: { version: 1, value: "78352adf9b9ea6c0b0fcce2e5ec34772cc7831ff829290da6a5fb81ebcfa64aa" },
        runtime_id: "rt_alice_assistant",
        connection: { id: "crm:work", label: "work", account: { id: "acct-9", verified: true } },
        action: {
          id: "crm.update_contact",
          title: "crm.update_contact",
          description: "Update a contact's fields.",
          declared_permission: "write",
          declared_scopes: ["contacts.write"],
        },
      },
    });
  });

  it("digests the JCS form: key order by UTF-16 code units, ES number and string forms", async () => {
    const input = { z: 1.5e-7, a: [-0, 100.0, 2 ** 53 - 1, 0.1, "é\u2028\u000f😀\"\\"], "ｚ": 1, "😀": 2, é: 3 };
    await adapter.authorizeAction(context({ input }));

    // Worked out with gowebpki/jcs.
    assert.deepEqual(sentInvocation(stub).digest, {
      version: 1,
      value: "6b58daadf5082f819895dd207e921ab55fb357a9f65e28ef0fdf306e313680e6",
    });
  });

  it("names an account the provider didn't report by the connection's name, unverified", async () => {
    await adapter.authorizeAction(
      context({
        connection: {
          summary: { id: "crm:work", connectionName: "work", profile: { accountId: "" } },
          providerAccountVerified: false,
        },
      }),
    );
    const labelled = sentInvocation(stub).connection;
    await adapter.authorizeAction(context({ connection: { ...context().connection, providerAccountVerified: false } }));
    const unverified = sentInvocation(stub).connection;

    assert.deepEqual(labelled, { id: "crm:work", label: "work", account: { id: "work", verified: false } });
    assert.deepEqual(unverified, { id: "crm:work", label: "work", account: { id: "acct-9", verified: false } });
  });

  it("refuses a lone surrogate in a string or a key, without asking", async () => {
    const inValue = await adapter.authorizeAction(context({ input: { note: "a\ud800b" } }));
    const inKey = await adapter.authorizeAction(context({ input: { ["\udc00"]: 1 } }));
    assert.equal(stub.requests.length, 0);
    const paired = await adapter.authorizeAction(context({ input: { note: "\ud83d\ude00" } }));

    assert.deepEqual(inValue, notPermitted);
    assert.deepEqual(inKey, notPermitted);
    assert.deepEqual(paired, { allowed: true });
  });

  it("refuses an integer that may have been rounded, from ±2^53 on, without asking", async () => {
    // 2^53 + 1 parses to 2^53, so 2^53 itself can't be told from a rounded value.
    const tooBig = await adapter.authorizeAction(context({ input: { amount: 2 ** 53 } }));
    const tooSmall = await adapter.authorizeAction(context({ input: { amount: [-(2 ** 53) - 2] } }));
    assert.equal(stub.requests.length, 0);
    const exact = await adapter.authorizeAction(context({ input: { amount: 2 ** 53 - 1 } }));

    assert.deepEqual(tooBig, notPermitted);
    assert.deepEqual(tooSmall, notPermitted);
    assert.deepEqual(exact, { allowed: true });
  });

  it("refuses a caller with no runtime token id without asking", async () => {
    const { runtimeTokenId: _, ...anonymous } = context();

    assert.deepEqual(await adapter.authorizeAction(anonymous), notPermitted);
    assert.equal(stub.requests.length, 0);
  });
});
