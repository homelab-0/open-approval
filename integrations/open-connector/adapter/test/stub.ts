// A stub of open-approval's Integration API: it records each request and
// answers with whatever the test scripts.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo, Socket } from "node:net";

export interface StubRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: IncomingMessage["headers"];
  body: unknown;
}

export interface StubReply {
  status: number;
  body?: unknown;
  /** Answer only after this long. */
  delayMs?: number;
  /** Drop the connection instead of answering. */
  drop?: boolean;
  /** Send the status and only part of the body, then drop the connection. */
  truncate?: boolean;
}

export type StubHandler = (request: StubRequest) => StubReply | Promise<StubReply>;

export interface Stub {
  url: string;
  requests: StubRequest[];
  /** Answers requests from now on; the default authorizes a write. */
  answer(handler: StubHandler): void;
  close(): Promise<void>;
}

export const authorized = (id = "11111111-1111-4111-8111-111111111111"): StubReply => ({
  status: 200,
  body: {
    id,
    grant: { id: "22222222-2222-4222-8222-222222222222", shape: "exact", expires_at: "2026-12-15T12:00:00Z" },
    outcome_due_by: "2999-01-01T00:00:00Z",
  },
});

export const problem = (status: number, code: string, extra: Record<string, unknown> = {}): StubReply => ({
  status,
  body: { type: `urn:open-approval:problem:${code}`, title: code, status, code, detail: `${code} detail`, ...extra },
});

export async function startStub(): Promise<Stub> {
  let handler: StubHandler = () => authorized();
  const requests: StubRequest[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const url = new URL(req.url ?? "/", "http://stub");
      const text = Buffer.concat(chunks).toString("utf8");
      const request: StubRequest = {
        method: req.method ?? "",
        path: url.pathname,
        query: url.searchParams,
        headers: req.headers,
        body: text === "" ? undefined : JSON.parse(text),
      };
      requests.push(request);
      void Promise.resolve(handler(request)).then(async (reply) => {
        if (reply.delayMs) await new Promise((resolve) => setTimeout(resolve, reply.delayMs));
        if (reply.drop) {
          req.socket.destroy();
          return;
        }
        const json = reply.status >= 400 ? "application/problem+json" : "application/json";
        const text = reply.body === undefined ? "" : JSON.stringify(reply.body);
        if (reply.truncate) {
          res.writeHead(reply.status, { "content-type": json, "content-length": Buffer.byteLength(text) });
          res.write(text.slice(0, text.length >> 1), () => req.socket.destroy());
          return;
        }
        res.writeHead(reply.status, { "content-type": json });
        res.end(text);
      });
    });
  });
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    answer(next: StubHandler): void {
      handler = next;
    },
    close(): Promise<void> {
      for (const socket of sockets) socket.destroy();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
