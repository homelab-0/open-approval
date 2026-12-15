// Builds the Invocation open-approval is asked about from what Open Connector
// tells authorizeAction.
import { createHash } from "node:crypto";
import type { AuthorizationContext } from "./hook-types.ts";
import { canonicalize, UnsupportedInput } from "./jcs.ts";
import { buildPreview } from "./preview.ts";
import { truncate } from "./text.ts";

/** The `integration` in every digest. open-approval only compares digests within one Integration. */
const digestIntegration = "open-connector";

export interface Invocation {
  digest: { version: 1; value: string };
  runtime_id: string;
  connection: InvocationConnection;
  action: InvocationAction;
  preview?: PreviewEntry[];
}

export interface InvocationConnection {
  id: string;
  label: string;
  account: { id: string; verified: boolean };
}

export interface InvocationAction {
  id: string;
  title: string;
  description?: string;
  declared_permission: string;
  declared_scopes?: string[];
}

export interface PreviewEntry {
  label: string;
  value: string;
}

/** Thrown for a call the adapter refuses without asking open-approval. */
export class LocalRefusal extends Error {}

/**
 * The Invocation for a run, given its Runtime and the input fields to preview.
 * The digest covers a deep copy of the validated input, so nothing the caller
 * does to it afterwards can change what was approved.
 */
export function buildInvocation(
  context: AuthorizationContext,
  runtimeId: string,
  previewPointers: readonly string[] = [],
): Invocation {
  const { summary } = context.connection;
  if (!summary) throw new LocalRefusal("the action has no connection");
  const connection: InvocationConnection = {
    id: identifier(summary.id, "connection id"),
    label: truncate(summary.connectionName || summary.id, 200),
    account: summary.profile.accountId
      ? {
          id: identifier(summary.profile.accountId, "account id"),
          verified: context.connection.providerAccountVerified,
        }
      : { id: identifier(summary.connectionName || summary.id, "connection name"), verified: false },
  };
  const action: InvocationAction = {
    id: context.action.id,
    title: context.action.id,
    declared_permission: context.action.operationType,
  };
  if (context.action.description) action.description = truncate(context.action.description, 2000);
  const scopes = context.action.requiredScopes.filter((scope) => scope.length > 0 && scope.length <= 256);
  if (scopes.length > 0) action.declared_scopes = scopes.slice(0, 50);

  let input: unknown;
  try {
    input = structuredClone(context.input);
  } catch {
    throw new UnsupportedInput("a value that isn't JSON data");
  }
  const canonical = canonicalize({
    version: 1,
    integration: digestIntegration,
    runtime: runtimeId,
    connection,
    action: action.id,
    resource: null,
    input,
  });
  const invocation: Invocation = {
    digest: { version: 1, value: createHash("sha256").update(canonical, "utf8").digest("hex") },
    runtime_id: identifier(runtimeId, "runtime token id"),
    connection,
    action,
  };
  const preview = buildPreview(previewPointers, input);
  if (preview.length > 0) invocation.preview = preview;
  return invocation;
}

/** An identifier as open-approval takes it; one too long to send is refused, never shortened into another. */
function identifier(value: string, what: string): string {
  if (value.length > 256) throw new LocalRefusal(`the ${what} is longer than 256 characters`);
  return value;
}
