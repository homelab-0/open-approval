/** At most `max` characters, cut on a code point and marked with an ellipsis. */
export function truncate(value: string, max: number): string {
  const points = Array.from(value);
  return points.length <= max ? value : `${points.slice(0, max - 1).join("")}…`;
}
