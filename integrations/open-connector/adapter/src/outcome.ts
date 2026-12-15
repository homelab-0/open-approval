// What a finished run means for its Outcome. Only what is certain is reported
// as executed or not-executed, so open-approval never assumes a write didn't
// happen.
import type { RunCompletion } from "./hook-types.ts";

export type Outcome = "executed" | "not-executed" | "unknown";

export function outcomeOf(completion: RunCompletion): Outcome {
  if (!completion.dispatched) return "not-executed";
  if (completion.result.ok) return "executed";
  // Even a 4xx in the result's details doesn't prove the provider refused the
  // write: Open Connector raises its own, e.g. 413 for an answer too large to read.
  return "unknown";
}
