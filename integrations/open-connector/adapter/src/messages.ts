// The five answers an agent gets when a call isn't authorized, each with a
// fixed message telling it what to do next.
import type { AuthorizationDecision } from "./hook-types.ts";

type Refusal = Extract<AuthorizationDecision, { allowed: false }>;

export function approvalPending(url: string | undefined, expiresAt: string | undefined): Refusal {
  const where = url ? ` at ${url}` : "";
  const until = expiresAt ? `; the request expires at ${expiresAt}` : "";
  return {
    allowed: false,
    code: "approval_pending",
    message:
      `Approval for this call was requested${where}${until}. Tell your user. ` +
      "Once it is approved, retry the identical call; a call with changed arguments needs a new approval. " +
      "Don't retry before then, and don't loop.",
    kind: "forbidden",
  };
}

export function approvalDenied(deniedUntil: string | undefined): Refusal {
  const when = deniedUntil ? ` before ${deniedUntil}` : "";
  return {
    allowed: false,
    code: "approval_denied",
    message: `A reviewer denied this call. Don't retry it${when}; ask your user what to do.`,
    kind: "forbidden",
  };
}

export function outcomeUnsettled(settleUrl: string | undefined): Refusal {
  const where = settleUrl ? ` at ${settleUrl}` : " in open-approval";
  return {
    allowed: false,
    code: "outcome_unsettled",
    message:
      "An earlier identical call may already have run. " +
      `Ask your user to check whether it did and to settle it${where}. Don't retry this call.`,
    kind: "conflict",
  };
}

export const notPermitted: Refusal = {
  allowed: false,
  code: "not_permitted",
  message: "This call is not allowed. Don't retry it.",
  kind: "forbidden",
};

export const approvalUnavailable: Refusal = {
  allowed: false,
  code: "approval_unavailable",
  message: "The approval service is unavailable, so nothing was done. Try again later.",
  kind: "unavailable",
};
