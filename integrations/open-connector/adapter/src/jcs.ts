// The JSON Canonicalization Scheme (RFC 8785). JCS is defined in terms of
// ECMAScript's own JSON serialization of numbers and strings, so those come
// from JSON.stringify; only key order needs doing by hand.

/** Thrown for a value JSON can't carry exactly: an integer from ±2^53 on, or anything but JSON data. */
export class UnsupportedInput extends Error {}

/** The JCS form of `value`. */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new UnsupportedInput("a number that isn't finite");
    // From 2^53 on, an integer may already have been rounded (2^53 + 1 parses to 2^53):
    // refuse it rather than sign a different value.
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new UnsupportedInput("an integer from ±2^53 on");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item: unknown) => canonicalize(item)).join(",")}]`;
  if (typeof value === "object" && isPlainObject(value)) {
    // The default sort compares UTF-16 code units, as JCS orders keys.
    const keys = Object.keys(value).sort();
    const record = value as Record<string, unknown>;
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`;
  }
  throw new UnsupportedInput("a value that isn't JSON data");
}

function isPlainObject(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
