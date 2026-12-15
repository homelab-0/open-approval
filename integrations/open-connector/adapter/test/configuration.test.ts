import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createOpenApprovalAdapter } from "../src/adapter.ts";

describe("configuration", () => {
  it("refuses to start without what it needs to ask open-approval", () => {
    const good = { url: "http://open-approval:8081", token: "t" };

    assert.throws(() => createOpenApprovalAdapter({ ...good, url: "" }), /url/);
    assert.throws(() => createOpenApprovalAdapter({ ...good, url: "open-approval:8081/v1" }), /url/);
    assert.throws(() => createOpenApprovalAdapter({ ...good, token: "" }), /token/);
    for (const wait of [-1, 51, 2.5]) assert.throws(() => createOpenApprovalAdapter({ ...good, wait }), /wait/);
    assert.throws(() => createOpenApprovalAdapter({ ...good, preview: { "crm.x": ["contactId"] } }), /JSON Pointer/);
    assert.doesNotThrow(() => createOpenApprovalAdapter({ ...good, wait: 0, preview: { "crm.x": ["/contactId"] } }));
  });
});
