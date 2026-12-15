// The preview Reviewers see: input fields the operator allowlisted per action,
// by JSON Pointer, never including anything that looks like a secret.
import type { PreviewEntry } from "./invocation.ts";
import { canonicalize } from "./jcs.ts";
import { truncate } from "./text.ts";

/** Action id → the JSON Pointers (RFC 6901) of the input fields to show. */
export type PreviewConfig = Readonly<Record<string, readonly string[]>>;

const maxEntries = 20;
const maxLabel = 100;
const maxValue = 200;

// From Open Connector's run-log redaction (src/server/actions/run-log-summary.ts).
const sensitiveKey =
  /access[-_]?key|account[-_]?key|api[-_]?key|authorization|client[-_]?secret|cookie|credential|password|private[-_]?key|refresh[-_]?token|secret|session|signature|token/i;
const sensitiveContext = /^(cookies?|credentials?|headers?|secrets?)$/i;
const credentialValue = /^(?:Basic|Bearer)\s+\S+|^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/i;

/** Throws if a pointer in the configuration isn't a JSON Pointer to a field. */
export function checkPreviewConfig(config: PreviewConfig): void {
  for (const [action, pointers] of Object.entries(config)) {
    for (const pointer of pointers) {
      if (!pointer.startsWith("/")) throw new Error(`preview for ${action}: "${pointer}" is not a JSON Pointer to a field`);
    }
  }
}

/** The preview entries for `input`, in the configured order. */
export function buildPreview(pointers: readonly string[], input: unknown): PreviewEntry[] {
  const entries: PreviewEntry[] = [];
  for (const pointer of pointers) {
    if (entries.length === maxEntries) break;
    const segments = parsePointer(pointer);
    if (segments.some((segment) => isSensitiveKey(segment))) continue;
    const found = resolve(input, segments);
    if (!found.present || containsSecret(found.value)) continue;
    const value = typeof found.value === "string" ? found.value : canonicalize(found.value);
    entries.push({ label: truncate(pointer, maxLabel), value: truncate(value, maxValue) });
  }
  return entries;
}

function parsePointer(pointer: string): string[] {
  return pointer
    .slice(1)
    .split("/")
    .map((segment) => segment.replaceAll("~1", "/").replaceAll("~0", "~"));
}

function resolve(input: unknown, segments: readonly string[]): { present: boolean; value?: unknown } {
  let value: unknown = input;
  for (const segment of segments) {
    if (Array.isArray(value)) {
      if (!/^(0|[1-9][0-9]*)$/.test(segment) || Number(segment) >= value.length) return { present: false };
      value = value[Number(segment)];
    } else if (value !== null && typeof value === "object" && Object.hasOwn(value, segment)) {
      value = (value as Record<string, unknown>)[segment];
    } else {
      return { present: false };
    }
  }
  return { present: true, value };
}

function isSensitiveKey(key: string): boolean {
  return sensitiveKey.test(key) || sensitiveContext.test(key);
}

/** Whether a value is, or holds, a credential-looking string or a field with a secret's name. */
function containsSecret(value: unknown): boolean {
  if (typeof value === "string") return credentialValue.test(value.trim());
  if (Array.isArray(value)) return value.some((item: unknown) => containsSecret(item));
  if (value !== null && typeof value === "object") {
    return Object.entries(value).some(([key, item]) => isSensitiveKey(key) || containsSecret(item));
  }
  return false;
}
