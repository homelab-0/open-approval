// What open-approval's answer to an Authorization means for the call.
import type { ApiResponse } from "./client.ts";
import type { AuthorizationDecision } from "./hook-types.ts";
import { approvalDenied, approvalPending, approvalUnavailable, notPermitted, outcomeUnsettled } from "./messages.ts";

/** Refusals the agent can't change by asking again: Policy and identity, and too many pending requests. */
const notPermittedCodes = new Set([
  "no_matching_rule",
  "denied_by_rule",
  "no_eligible_reviewer",
  "unknown_runtime",
  "runtime_disabled",
  "too_many_pending",
]);

export type Answer =
  | { kind: "authorized"; authorizationId: string; outcomeDueBy?: string }
  | { kind: "refused"; decision: AuthorizationDecision }
  /** An answer the adapter can't act on; the call fails closed. */
  | { kind: "unexpected"; reason: string };

export function readAnswer(response: ApiResponse): Answer {
  const body = record(response.body);
  if (response.status === 200) {
    const id = body?.["id"];
    if (typeof id !== "string" || !record(body?.["grant"])) return { kind: "unexpected", reason: "malformed Authorization" };
    const dueBy = body?.["outcome_due_by"];
    return typeof dueBy === "string"
      ? { kind: "authorized", authorizationId: id, outcomeDueBy: dueBy }
      : { kind: "authorized", authorizationId: id };
  }
  const code = body?.["code"];
  switch (code) {
    case "approval_pending": {
      const request = record(body?.["approval_request"]);
      return { kind: "refused", decision: approvalPending(text(request?.["url"]), text(request?.["expires_at"])) };
    }
    case "approval_denied":
      return { kind: "refused", decision: approvalDenied(text(body?.["denied_until"])) };
    case "outcome_unsettled":
      return { kind: "refused", decision: outcomeUnsettled(text(body?.["settle_url"])) };
    default:
      if (typeof code === "string" && notPermittedCodes.has(code)) return { kind: "refused", decision: notPermitted };
      if (response.status === 503) return { kind: "refused", decision: approvalUnavailable };
      return { kind: "unexpected", reason: `${response.status} ${typeof code === "string" ? code : "without a code"}` };
  }
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}
