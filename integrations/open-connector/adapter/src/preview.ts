// The preview Reviewers see: input fields the operator allowlisted per action,
// by JSON Pointer, never including anything that looks like a secret.
import type { PreviewEntry } from "./invocation.ts";
import { canonicalize } from "./jcs.ts";
import { isRecord } from "./record.ts";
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
const sensitiveUrlContext = /callback|download|presigned|signed|temporary|webhook/i;
const urlWithAuthority = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i;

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
    if (!found.present) continue;
    const shown = reveal(found.value, segments);
    if (shown === hidden) continue;
    const value = typeof shown === "string" ? shown : canonicalize(shown);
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
    } else if (isRecord(value) && Object.hasOwn(value, segment)) {
      value = value[segment];
    } else {
      return { present: false };
    }
  }
  return { present: true, value };
}

function isSensitiveKey(key: string): boolean {
  return sensitiveKey.test(key) || sensitiveContext.test(key);
}

const hidden: unique symbol = Symbol("hidden");

/**
 * The value as Reviewers may see it, as Open Connector's run log keeps it: a
 * URL only as its origin. `hidden` if it is, or holds, a credential-looking
 * string, a URL that carries a secret, or a field with a secret's name.
 */
function reveal(value: unknown, path: readonly string[]): unknown {
  if (typeof value === "string") return revealString(value, path);
  if (Array.isArray(value)) {
    const items = value.map((item: unknown, index) => reveal(item, [...path, String(index)]));
    return items.includes(hidden) ? hidden : items;
  }
  if (isRecord(value)) {
    // No prototype, so a field named __proto__ is a field like any other.
    const shown: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const [key, item] of Object.entries(value)) {
      const revealed = isSensitiveKey(key) ? hidden : reveal(item, [...path, key]);
      if (revealed === hidden) return hidden;
      shown[key] = revealed;
    }
    return shown;
  }
  return value;
}

function revealString(value: string, path: readonly string[]): string | typeof hidden {
  if (credentialValue.test(value.trim())) return hidden;
  // Judge a URL as the URL parser reads it: " https://", "https:\\" and "ht\ttps://" are all URLs.
  const read = asTheParserReads(value);
  const protocolRelative = read.startsWith("//");
  const url = parseUrl(value, protocolRelative);
  if (!urlWithAuthority.test(read) && !(url !== undefined && url.host !== "")) return value;
  // A URL that doesn't parse could hide anything after its host.
  if (url === undefined) return hidden;
  const sensitive =
    sensitiveUrlContext.test(path.join(".")) ||
    url.username !== "" ||
    url.password !== "" ||
    hasUserinfo(read) ||
    hasSensitiveQueryKey(read);
  if (sensitive) return hidden;
  if (protocolRelative) return `//${url.host}`;
  // Non-special schemes such as s3 have a null origin.
  return url.origin === "null" ? `${url.protocol}//${url.host}` : url.origin;
}

/**
 * The string as the URL parser sees it: without leading or trailing C0
 * controls and spaces, without tabs and newlines, and with backslashes as
 * the slashes they are in special URLs.
 */
function asTheParserReads(value: string): string {
  return value
    .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "")
    .replace(/[\t\n\r]/g, "")
    .replaceAll("\\", "/");
}

function parseUrl(value: string, protocolRelative: boolean): URL | undefined {
  try {
    return new URL(value, protocolRelative ? "https://preview.invalid" : undefined);
  } catch {
    return undefined;
  }
}

/** Userinfo (user@ or user:pass@) in a URL's authority, even in a string that doesn't parse as a URL. */
function hasUserinfo(value: string): boolean {
  for (let index = value.indexOf("//") + 2; index < value.length; index += 1) {
    const character = value[index];
    if (character === "@") return true;
    if (character === "/" || character === "?" || character === "#") return false;
  }
  return false;
}

function hasSensitiveQueryKey(value: string): boolean {
  const queryStart = value.indexOf("?");
  if (queryStart === -1) return false;
  return [...new URLSearchParams(value.slice(queryStart + 1)).keys()].some((name) => sensitiveKey.test(name));
}
