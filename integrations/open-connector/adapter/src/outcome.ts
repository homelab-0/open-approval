// What a finished run means for its Outcome. Only what is certain is reported
// as executed or not-executed; anything else is unknown, so open-approval
// never assumes a write didn't happen.
import type { RunCompletion } from "./hook-types.ts";

export type Outcome = "executed" | "not-executed" | "unknown";

export function outcomeOf(completion: RunCompletion): Outcome {
  if (!completion.dispatched) return "not-executed";
  if (completion.result.ok) return "executed";
  const status = providerStatus(completion.result.error?.details);
  // The provider refused the request outright.
  if (status !== undefined && status >= 400 && status < 500) return "not-executed";
  return "unknown";
}

function providerStatus(details: unknown): number | undefined {
  if (details === null || typeof details !== "object") return undefined;
  const status = (details as { status?: unknown }).status;
  return typeof status === "number" && Number.isInteger(status) ? status : undefined;
}
