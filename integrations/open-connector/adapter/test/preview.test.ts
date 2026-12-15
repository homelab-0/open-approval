import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { createOpenApprovalAdapter } from "../src/adapter.ts";
import { context } from "./fixtures.ts";
import { startStub, type Stub } from "./stub.ts";

describe("the preview", () => {
  let stub: Stub;
  before(async () => {
    stub = await startStub();
  });
  after(() => stub.close());
  beforeEach(() => {
    stub.requests.length = 0;
  });

  const sentPreview = (): unknown =>
    (stub.requests.at(-1)?.body as { invocation: { preview?: unknown } }).invocation.preview;

  it("shows only the allowlisted fields, stringified, and leaves out the ones absent", async () => {
    const adapter = createOpenApprovalAdapter({
      url: stub.url,
      token: "t",
      preview: {
        "crm.update_contact": ["/contactId", "/fields/vip", "/fields/score", "/fields", "/tags/1", "/a~1b~0c", "/nope"],
      },
    });

    await adapter.authorizeAction(
      context({
        input: { contactId: "c-42", fields: { vip: true, score: 7 }, tags: ["x", "y"], "a/b~c": null, other: "hidden" },
      }),
    );

    assert.deepEqual(sentPreview(), [
      { label: "/contactId", value: "c-42" },
      { label: "/fields/vip", value: "true" },
      { label: "/fields/score", value: "7" },
      { label: "/fields", value: '{"score":7,"vip":true}' },
      { label: "/tags/1", value: "y" },
      { label: "/a~1b~0c", value: "null" },
    ]);
  });

  it("never shows a secret, even one the operator listed", async () => {
    const adapter = createOpenApprovalAdapter({
      url: stub.url,
      token: "t",
      preview: {
        "crm.update_contact": ["/apiKey", "/auth/password", "/headers/x", "/note", "/jwt", "/basic", "/name"],
      },
    });

    await adapter.authorizeAction(
      context({
        input: {
          apiKey: "k",
          auth: { password: "p" },
          headers: { x: "1" },
          note: "Bearer abc.def",
          jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
          basic: "Basic dXNlcjpwYXNz",
          name: "Dana",
        },
      }),
    );

    assert.deepEqual(sentPreview(), [{ label: "/name", value: "Dana" }]);
  });

  it("sends at most 20 entries of at most 200 characters, and none for an action not listed", async () => {
    const pointers = Array.from({ length: 25 }, (_, i) => `/f${i}`);
    const input = Object.fromEntries(pointers.map((pointer, i) => [pointer.slice(1), i === 0 ? "é".repeat(250) : i]));
    const adapter = createOpenApprovalAdapter({ url: stub.url, token: "t", preview: { "crm.update_contact": pointers } });

    await adapter.authorizeAction(context({ input }));
    const preview = sentPreview() as { label: string; value: string }[];
    await adapter.authorizeAction(context({ action: { ...context().action, id: "crm.delete_contact" } }));

    assert.equal(preview.length, 20);
    assert.equal(preview[0]?.value, `${"é".repeat(199)}…`);
    assert.deepEqual(preview[19], { label: "/f19", value: "19" });
    assert.equal(sentPreview(), undefined);
  });
});
