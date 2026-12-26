// A virtual clock for tests. Exercises take a `now: () => number` and never
// read Date.now() or start timers, so a test can stand on the exact
// millisecond a token expires.

export interface Clock {
	/** The current time in milliseconds since the Unix epoch, like Date.now(). */
	now(): number;
	/** Moves the clock forward by ms milliseconds. A negative step throws: use set() to go back. */
	advance(ms: number): void;
	/** Moves the clock to ms, forward or backward. Going back is how a test models a skewed or reset system clock. */
	set(ms: number): void;
}

function requireTime(ms: number, what: string): void {
	// A NaN time makes every comparison false, so a check like `now > exp`
	// passes. Refuse it here so no test runs on one by accident.
	if (!Number.isSafeInteger(ms) || ms < 0) {
		throw new RangeError(`${what} must be a whole number of milliseconds from 0 to ${Number.MAX_SAFE_INTEGER}, got ${ms}`);
	}
}

/** A clock that starts at start (milliseconds since the epoch) and moves only when told. */
export function createClock(start: number): Clock {
	requireTime(start, "the start time");
	let current = start;
	return {
		now: () => current,
		advance: (ms) => {
			requireTime(ms, "advance");
			requireTime(current + ms, "the time after advance");
			current += ms;
		},
		set: (ms) => {
			requireTime(ms, "set");
			current = ms;
		},
	};
}
