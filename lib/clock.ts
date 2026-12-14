/**
 * The one injectable clock. Nothing else in the codebase reads the time (a lint rule enforces it),
 * so every timestamp in a test is one the test chose.
 */
export interface Clock {
  now(): Date;
}

export const systemClock: Clock = {
  now: () => new Date(),
};

/** A clock for tests: starts at the given instant and only moves when told to. */
export function fixedClock(iso: string): Clock & { advance(ms: number): void } {
  let current = new Date(iso).getTime();
  return {
    now: () => new Date(current),
    advance(ms: number) {
      current += ms;
    },
  };
}
