// I AM NOT DONE

// Online guessing needs a limit, but a lockout after 5 wrong tries lets anyone
// lock a victim out by typing 5 wrong passwords for them (a denial of
// service). Slow guessing down instead: each consecutive failure makes the
// next wait longer, a success clears the count, and only the 100th
// consecutive failure disables the authenticator. NIST SP 800-63B-4 section
// 3.2.2: "limit consecutive failed authentication attempts ... to no more than
// 100 by disabling that authenticator", with "a period of time that increases
// ... (e.g., 30 seconds up to an hour)".
//
//	Math.min(2 ** 3, 5); // 5: Math.min applies a cap to a growing value
//
// TODO:
//  1. In waitMs, wait 30 seconds after the first failure, doubling per
//     consecutive failure, never more than one hour.
export const MAX_FAILURES = 100;

export type Decision = { readonly allowed: true } | { readonly allowed: false; readonly disabled: boolean; readonly retryAfterMs: number };

export interface Throttle {
	check(account: string): Decision;
	fail(account: string): void;
	succeed(account: string): void;
}

function waitMs(failures: number): number {
	if (failures >= 5) return Number.POSITIVE_INFINITY;
	return 0;
}

interface State {
	failures: number;
	lastFailureAt: number;
}

export function createThrottle(now: () => number): Throttle {
	const states = new Map<string, State>();
	return {
		check(account) {
			const state = states.get(account);
			if (!state) return { allowed: true };
			if (state.failures >= MAX_FAILURES) return { allowed: false, disabled: true, retryAfterMs: Number.POSITIVE_INFINITY };
			const retryAfterMs = state.lastFailureAt + waitMs(state.failures) - now();
			return retryAfterMs > 0 ? { allowed: false, disabled: false, retryAfterMs } : { allowed: true };
		},
		fail(account) {
			const state = states.get(account) ?? { failures: 0, lastFailureAt: 0 };
			states.set(account, { failures: state.failures + 1, lastFailureAt: now() });
		},
		succeed(account) {
			states.delete(account);
		},
	};
}

export type Outcome = "ok" | "wrong" | "wait" | "disabled";

/** One login attempt: a waiting account is not even checked, so the owner's wait cannot be extended by guesses. */
export function attempt(throttle: Throttle, account: string, verify: () => boolean): Outcome {
	const decision = throttle.check(account);
	if (!decision.allowed) return decision.disabled ? "disabled" : "wait";
	if (verify()) {
		throttle.succeed(account);
		return "ok";
	}
	throttle.fail(account);
	return "wrong";
}
