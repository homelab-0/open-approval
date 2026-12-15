// A small client for open-approval's Integration API, on node:http, with a
// deadline, a connect timeout and the caller's abort signal.
import http from "node:http";
import https from "node:https";

export interface ApiResponse {
  status: number;
  /** The parsed JSON body; undefined if there was none or it wasn't JSON. */
  body: unknown;
}

/** The request didn't reach open-approval, or its connection failed before an answer. */
export class NetworkError extends Error {}

/** open-approval didn't answer before the deadline. */
export class DeadlineExceeded extends Error {}

export interface PostRequest {
  /** Path and query, relative to the service's base URL. */
  path: string;
  idempotencyKey: string;
  body: unknown;
  deadlineMs: number;
  connectTimeoutMs: number;
  signal?: AbortSignal | undefined;
}

export interface ApiClient {
  post(request: PostRequest): Promise<ApiResponse>;
}

/** A client for the service at `baseUrl`, authenticating with `token`. */
export function createApiClient(baseUrl: string, token: string): ApiClient {
  const base = new URL(baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`);
  return {
    post: (request: PostRequest): Promise<ApiResponse> =>
      send(new URL(request.path.replace(/^\//, ""), base), token, request),
  };
}

function send(url: URL, token: string, request: PostRequest): Promise<ApiResponse> {
  const { signal } = request;
  return new Promise<ApiResponse>((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const payload = JSON.stringify(request.body);
    const transport = url.protocol === "https:" ? https : http;
    const req = transport.request(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "content-length": Buffer.byteLength(payload),
        "idempotency-key": request.idempotencyKey,
        accept: "application/json, application/problem+json",
      },
    });
    let settled = false;
    const finish = (): void => {
      settled = true;
      clearTimeout(deadline);
      clearTimeout(connectTimer);
      signal?.removeEventListener("abort", abort);
    };
    const fail = (error: unknown): void => {
      if (settled) return;
      finish();
      req.destroy();
      reject(error);
    };
    const abort = (): void => fail(signal?.reason);
    const deadline = setTimeout(
      () => fail(new DeadlineExceeded(`no answer within ${request.deadlineMs} ms`)),
      request.deadlineMs,
    );
    const connectTimer = setTimeout(
      () => fail(new NetworkError(`no connection within ${request.connectTimeoutMs} ms`)),
      request.connectTimeoutMs,
    );
    signal?.addEventListener("abort", abort, { once: true });
    req.on("socket", (socket) => {
      // A reused keep-alive socket is already connected.
      if (socket.connecting) socket.once("connect", () => clearTimeout(connectTimer));
      else clearTimeout(connectTimer);
    });
    req.on("error", (error: Error) => fail(new NetworkError(error.message)));
    req.on("response", (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("error", (error: Error) => {
        // A 4xx is an answer even if its body is cut off: it mustn't be retried.
        const status = res.statusCode ?? 0;
        if (status >= 400 && status < 500 && !settled) {
          finish();
          resolve({ status, body: undefined });
        } else {
          fail(new NetworkError(error.message));
        }
      });
      res.on("end", () => {
        if (settled) return;
        finish();
        resolve({ status: res.statusCode ?? 0, body: parse(Buffer.concat(chunks).toString("utf8")) });
      });
    });
    req.end(payload);
  });
}

function parse(text: string): unknown {
  try {
    return text === "" ? undefined : JSON.parse(text);
  } catch {
    return undefined;
  }
}
