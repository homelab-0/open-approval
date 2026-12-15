// A circuit breaker: after `threshold` failures in a row, calls fail fast
// for `openMs`. The next call after that is let through; if it fails too,
// the breaker opens again at once.

export interface CircuitBreaker {
  isOpen(): boolean;
  succeeded(): void;
  failed(): void;
}

export function createCircuitBreaker(threshold: number, openMs: number): CircuitBreaker {
  let failures = 0;
  let openUntil = 0;
  return {
    isOpen: (): boolean => Date.now() < openUntil,
    succeeded(): void {
      failures = 0;
    },
    failed(): void {
      failures += 1;
      if (failures >= threshold) openUntil = Date.now() + openMs;
    },
  };
}
