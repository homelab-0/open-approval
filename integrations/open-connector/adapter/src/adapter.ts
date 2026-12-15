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
interface AwaitedOutcome {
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
/**
 * How long past its due time a write is still remembered. A late definitive
 * Outcome settles one open-approval recorded as unknown; a run still going a
 * day later is taken never to end, which keeps the memory bounded.
 */
const lateOutcomeMs = 24 * 60 * 60 * 1_000;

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
  /** By execution id: each write whose Outcome isn't reported yet. */
  const awaited = new Map<string, AwaitedOutcome>();
  const closed = new AbortController();

  /**
   * Posts once, and once more with the same key after a network error or a
   * 503, within one deadline for both. Resolves to "unavailable" when
   * open-approval couldn't answer, or answered with a 5xx; rejects with the
   * signal's reason when the signal aborts.
   */
  async function postWithRetry(request: PostRequest): Promise<ApiResponse | { unavailable: string }> {
    const deadline = Date.now() + request.deadlineMs;
    for (let attempt = 1; ; attempt++) {
      const left = deadline - Date.now();
      if (left <= 0) return { unavailable: "no time left to retry" };
      let response: ApiResponse;
      try {
        response = await client.post({ ...request, deadlineMs: left });
      } catch (error) {
        if (request.signal?.aborted) throw request.signal.reason;
        if (!(error instanceof NetworkError || error instanceof DeadlineExceeded)) throw error;
        if (error instanceof NetworkError && attempt === 1) continue;
        return { unavailable: error.message };
      }
      if (response.status < 500) return response;
      if (response.status !== 503 || attempt > 1) return { unavailable: `answered ${response.status}` };
    }
  }

  return {
    async authorizeAction(context: AuthorizationContext): Promise<AuthorizationDecision> {
      const fields = { actionId: context.action.id, executionId: context.executionId };
      const refuse = (reason: string): AuthorizationDecision => {
        options.logger?.warn({ ...fields, reason }, "open-approval: call refused");
        return notPermitted;
      };
      if (!context.runtimeTokenId) return refuse("no runtime token id");
      let invocation: Invocation;
      try {
        invocation = buildInvocation(context, context.runtimeTokenId, preview[context.action.id]);
      } catch (error) {
        if (error instanceof UnsupportedInput) return refuse(`unsupported_input: ${error.message}`);
        if (error instanceof LocalRefusal) return refuse(error.message);
        throw error;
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
            forgetLapsed();
            awaited.set(context.executionId, {
              authorizationId: answer.authorizationId,
              dueBy: Date.parse(answer.outcomeDueBy),
            });
          }
          return { allowed: true };
        case "refused":
          return answer.refusal;
        case "unexpected":
          options.logger?.warn({ ...fields, reason: answer.reason }, "open-approval: unexpected answer");
          return approvalUnavailable;
      }
    },

    async onResult(completion: RunCompletion): Promise<void> {
      const { executionId } = completion.context;
      const write = awaited.get(executionId);
      if (!write) return;
      awaited.delete(executionId);
      await report(executionId, write, outcomeOf(completion));
    },

    close(): void {
      closed.abort();
      awaited.clear();
    },
  };

  /** Reports an Outcome, retrying while open-approval can't take it, until it is due. */
  async function report(executionId: string, write: AwaitedOutcome, outcome: Outcome): Promise<void> {
    const fields = { executionId, authorizationId: write.authorizationId, outcome };
    for (let attempt = 1; ; attempt++) {
      let response: ApiResponse | { unavailable: string };
      try {
        response = await postWithRetry({
          path: `/v1/authorizations/${encodeURIComponent(write.authorizationId)}/outcome`,
          idempotencyKey: `${executionId}:outcome`,
          body: { outcome },
          deadlineMs: answerAllowanceMs,
          connectTimeoutMs,
          signal: closed.signal,
        });
      } catch (error) {
        if (!closed.signal.aborted) {
          options.logger?.warn({ ...fields, reason: String(error) }, "open-approval: Outcome not reported");
        }
        return;
      }
      if (!("unavailable" in response)) {
        // 409: it was settled already. Anything else won't change on a retry.
        if (response.status >= 300 && response.status !== 409) {
          options.logger?.warn({ ...fields, status: response.status }, "open-approval: Outcome refused");
        }
        return;
      }
      const delay = reportBackoffMs(attempt);
      if (!(Date.now() + delay < write.dueBy)) {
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

  /** Forgets writes whose Outcome was due a day ago or more, which Open Connector never reported back. */
  function forgetLapsed(): void {
    const now = Date.now();
    for (const [executionId, write] of awaited) if (!(write.dueBy + lateOutcomeMs > now)) awaited.delete(executionId);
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
