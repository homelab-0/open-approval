// The parts of Open Connector's `authorizeAction` and `onResult` types (patches
// 0001, 0002 and 0004 in ../patches) that the adapter reads. CI checks the
// adapter's hooks against the patched Open Connector's own types.

/** What `authorizeAction` is told about a run about to dispatch. */
export interface AuthorizationContext {
  executionId: string;
  action: AuthorizationAction;
  /** A copy of the validated input. */
  input: unknown;
  runtimeTokenId?: string;
  connection: AuthorizationConnection;
  /** Aborted when the run is cancelled. */
  signal?: AbortSignal;
}

export interface AuthorizationAction {
  id: string;
  description: string;
  operationType: string;
  requiredScopes: readonly string[];
}

export interface AuthorizationConnection {
  summary?: ConnectionSummary;
  /** Whether `summary.profile.accountId` came from the provider. */
  providerAccountVerified: boolean;
}

export interface ConnectionSummary {
  id: string;
  connectionName: string;
  profile: { accountId: string };
}

/** The adapter's answer to `authorizeAction`. */
export type AuthorizationDecision =
  | { allowed: true }
  | { allowed: false; code: string; message: string; kind: "forbidden" | "conflict" | "unavailable" };

/** How a run cleared to dispatch ended, as `onResult` is told. */
export interface RunCompletion {
  context: AuthorizationContext;
  result: RunResult;
  /** Whether the executor was started. */
  dispatched: boolean;
}

export interface RunResult {
  ok: boolean;
  /** Not read: a run that failed after dispatch may have written, whatever its error says. */
  error?: { code: string; details?: unknown };
}
