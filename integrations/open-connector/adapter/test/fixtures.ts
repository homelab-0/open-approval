import type { AuthorizationContext, RunCompletion } from "../src/hook-types.ts";

/** A write to a CRM through a connection whose account the provider verified. */
export function context(overrides: Partial<AuthorizationContext> = {}): AuthorizationContext {
  return {
    executionId: "33333333-3333-4333-8333-333333333333",
    action: {
      id: "crm.update_contact",
      description: "Update a contact's fields.",
      operationType: "write",
      requiredScopes: ["contacts.write"],
    },
    input: { contactId: "c-42", fields: { email: "dana@example.com", vip: true, score: 7 } },
    runtimeTokenId: "rt_alice_assistant",
    connection: {
      summary: { id: "crm:work", connectionName: "work", profile: { accountId: "acct-9" } },
      providerAccountVerified: true,
    },
    ...overrides,
  };
}

export function completion(overrides: Partial<RunCompletion> = {}): RunCompletion {
  return { context: context(), result: { ok: true }, dispatched: true, ...overrides };
}
