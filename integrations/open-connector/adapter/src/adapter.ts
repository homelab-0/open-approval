// open-approval's Open Connector adapter: the `authorizeAction` and `onResult`
// hooks, implemented with open-approval's Integration API.
import { readAnswer } from "./answers.ts";
import { createCircuitBreaker } from "./breaker.ts";
import { type ApiResponse, createApiClient, DeadlineExceeded, NetworkError, type PostRequest } from "./client.ts";
import type { AuthorizationContext, AuthorizationDecision, RunCompletion } from "./hook-types.ts";
import { buildInvocation, type Invocation, LocalRefusal } from "./invocation.ts";
import { UnsupportedInput } from "./jcs.ts";
import { approvalUnavailable, notPermitted } from "./messages.ts";
import { type Outcome, outcomeOf } from "./outcome.ts";
import { checkPreviewConfig, type PreviewConfig } from "./preview.ts";

export interface OpenApprovalAdapterOptions {
  /** Base URL of open-approval's Integration API. */
  url: string;
  /** The Integration's bearer token. */
  token: string;
  /** Seconds to wait for a Decision on each Authorization, 0 to 50; 20 by default. */
  wait?: number;
  /** Action id → JSON Pointers of the input fields Reviewers see. Nothing by default. */
  preview?: PreviewConfig;
  logger?: AdapterLogger;
}

/** Where the adapter says why it refused or failed a call; Open Connector's logger fits. */
export interface AdapterLogger {
  warn(fields: Record<string, unknown>, message: string): void;
}

export interface OpenApprovalAdapter {
  /** Open Connector's `authorizeAction` hook. */
  authorizeAction(context: AuthorizationContext): Promise<AuthorizationDecision>;
  /**
   * Open Connector's `onResult` callback: reports the Outcome of a write the
   * adapter authorized. Resolves once it is reported, or given up on.
   */
  onResult(completion: RunCompletion): Promise<void>;
  /** Stops reporting Outcomes still being retried. */
  close(): void;
}

/** A write open-approval authorized, whose Outcome is due by `dueBy`. */
interface Claim {
  authorizationId: string;
  dueBy: number;
}

const connectTimeoutMs = 2_000;
const breakerThreshold = 5;
const breakerOpenMs = 10_000;
/** Between reports open-approval couldn't take: doubling from 1 s, up to 30 s. */
const reportBackoffMs = (attempt: number): number => Math.min(1_000 * 2 ** (attempt - 1), 30_000);
/** On top of `wait`: how long open-approval may take to answer. */
const answerAllowanceMs = 5_000;

/** The adapter; it throws if `options` can't work, so a misconfiguration never means "approval off". */
export function createOpenApprovalAdapter(options: OpenApprovalAdapterOptions): OpenApprovalAdapter {
  checkUrl(options.url);
  if (!options.token) throw new Error("open-approval adapter: a token is required");
  const wait = options.wait ?? 20;
  if (!Number.isInteger(wait) || wait < 0 || wait > 50) {
    throw new Error(`open-approval adapter: wait must be a whole number of seconds from 0 to 50, not ${wait}`);
  }
  const preview = options.preview ?? {};
  checkPreviewConfig(preview);
  const client = createApiClient(options.url, options.token);
  const breaker = createCircuitBreaker(breakerThreshold, breakerOpenMs);
  /** By execution id: the Authorization of each write whose Outcome isn't reported yet. */
  const claims = new Map<string, Claim>();
  const closed = new AbortController();

  /**
   * Posts once, and once more with the same key after a network error or a
   * 503. Resolves to "unavailable" when open-approval couldn't answer, and
   * rejects with the signal's reason when the run is cancelled.
   */
  async function postWithRetry(request: PostRequest): Promise<ApiResponse | { unavailable: string }> {
    for (let attempt = 1; ; attempt++) {
      let response: ApiResponse;
      try {
        response = await client.post(request);
      } catch (error) {
        if (request.signal?.aborted) throw request.signal.reason;
        if (!(error instanceof NetworkError || error instanceof DeadlineExceeded)) throw error;
        if (error instanceof NetworkError && attempt === 1) continue;
        return { unavailable: error.message };
      }
      if (response.status !== 503) return response;
      if (attempt > 1) return { unavailable: "503" };
    }
  }

  return {
    async authorizeAction(context: AuthorizationContext): Promise<AuthorizationDecision> {
      const fields = { actionId: context.action.id, executionId: context.executionId };
      if (!context.runtimeTokenId) {
        options.logger?.warn({ ...fields, reason: "no runtime token id" }, "open-approval: call refused");
        return notPermitted;
      }
      let invocation: Invocation;
      try {
        invocation = buildInvocation(context, context.runtimeTokenId, preview[context.action.id]);
      } catch (error) {
        if (!(error instanceof LocalRefusal || error instanceof UnsupportedInput)) throw error;
        const reason = error instanceof UnsupportedInput ? `unsupported_input: ${error.message}` : error.message;
        options.logger?.warn({ ...fields, reason }, "open-approval: call refused");
        return notPermitted;
      }
      if (breaker.isOpen()) return approvalUnavailable;
      const response = await postWithRetry({
        path: `/v1/authorizations?wait=${wait}`,
        idempotencyKey: context.executionId,
        body: { invocation },
        deadlineMs: wait * 1000 + answerAllowanceMs,
        connectTimeoutMs,
        signal: context.signal,
      });
      if ("unavailable" in response) {
        breaker.failed();
        options.logger?.warn({ ...fields, reason: response.unavailable }, "open-approval: unavailable");
        return approvalUnavailable;
      }
      breaker.succeeded();
      const answer = readAnswer(response);
      switch (answer.kind) {
        case "authorized":
          if (answer.outcomeDueBy !== undefined) {
            forgetLapsedClaims();
            claims.set(context.executionId, {
              authorizationId: answer.authorizationId,
              dueBy: Date.parse(answer.outcomeDueBy),
            });
          }
          return { allowed: true };
        case "refused":
          return answer.decision;
        case "unexpected":
          options.logger?.warn({ ...fields, reason: answer.reason }, "open-approval: unexpected answer");
          return approvalUnavailable;
      }
    },

    async onResult(completion: RunCompletion): Promise<void> {
      const { executionId } = completion.context;
      const claim = claims.get(executionId);
      if (!claim) return;
      claims.delete(executionId);
      await report(executionId, claim, outcomeOf(completion));
    },

    close(): void {
      closed.abort();
      claims.clear();
    },
  };

  /** Reports an Outcome, retrying while open-approval can't take it, until its claim window ends. */
  async function report(executionId: string, claim: Claim, outcome: Outcome): Promise<void> {
    const fields = { executionId, authorizationId: claim.authorizationId, outcome };
    for (let attempt = 1; ; attempt++) {
      let response: ApiResponse | { unavailable: string };
      try {
        response = await postWithRetry({
          path: `/v1/authorizations/${encodeURIComponent(claim.authorizationId)}/outcome`,
          idempotencyKey: `${executionId}:outcome`,
          body: { outcome },
          deadlineMs: answerAllowanceMs,
          connectTimeoutMs,
          signal: closed.signal,
        });
      } catch {
        return; // closed
      }
      if (!("unavailable" in response)) {
        // 409: it was settled already. Anything else won't change on a retry.
        if (response.status >= 300 && response.status !== 409) {
          options.logger?.warn({ ...fields, status: response.status }, "open-approval: Outcome refused");
        }
        return;
      }
      const delay = reportBackoffMs(attempt);
      if (!(Date.now() + delay < claim.dueBy)) {
        options.logger?.warn({ ...fields, reason: response.unavailable }, "open-approval: Outcome not reported");
        return;
      }
      if (!(await sleep(delay, closed.signal))) return; // closed
    }
  }

  /** Resolves to true after `ms`, or to false at once when `signal` aborts. */
  function sleep(ms: number, signal: AbortSignal): Promise<boolean> {
    return new Promise((resolve) => {
      if (signal.aborted) {
        resolve(false);
        return;
      }
      const wake = (): void => {
        signal.removeEventListener("abort", stop);
        resolve(true);
      };
      const stop = (): void => {
        clearTimeout(timer);
        resolve(false);
      };
      const timer = setTimeout(wake, ms);
      signal.addEventListener("abort", stop, { once: true });
    });
  }

  function forgetLapsedClaims(): void {
    const now = Date.now();
    for (const [executionId, claim] of claims) if (!(claim.dueBy > now)) claims.delete(executionId);
  }
}

function checkUrl(url: string): void {
  let parsed: URL | undefined;
  try {
    parsed = new URL(url);
  } catch {
    parsed = undefined;
  }
  if (parsed?.protocol !== "http:" && parsed?.protocol !== "https:") {
    throw new Error(`open-approval adapter: url must be an http or https URL, not "${url}"`);
  }
}
