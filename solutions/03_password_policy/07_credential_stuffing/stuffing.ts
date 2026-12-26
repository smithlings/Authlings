// Credential stuffing replays a breach: one source address tries one or two
// guesses on each of thousands of accounts, so a counter per account never
// fires. Count failures per source address across accounts as well, and do
// not let a success clear the address (the attacker owns an account to
// reset it with). OWASP Credential Stuffing Prevention Cheat Sheet: treat "an
// IP address that has tried to login to multiple accounts" as a risk
// signal. Here: at most 20 failures per address in 15 minutes.
//
//	new Map<string, number[]>().get("203.0.113.7") ?? []; // the failure times of one address
//
// TODO:
//  1. Remember the time of each failure per address, and refuse an address
//     with 20 failures in the last 15 minutes, with the time left to wait.
//     (succeed already clears only the account; leave it that way.)
export const ADDRESS_LIMIT = 20;
export const WINDOW_MS = 15 * 60 * 1000;

export type Decision = { readonly allowed: true } | { readonly allowed: false; readonly retryAfterMs: number };

export interface Limiter {
	check(account: string, address: string): Decision;
	fail(account: string, address: string): void;
	succeed(account: string, address: string): void;
}

/** 30 seconds after the first consecutive failure, doubling, at most an hour. */
function waitMs(failures: number): number {
	return failures === 0 ? 0 : Math.min(30_000 * 2 ** (failures - 1), 3_600_000);
}

interface State {
	failures: number;
	lastFailureAt: number;
}

export function createLimiter(now: () => number): Limiter {
	const byAccount = new Map<string, State>();
	const byAddress = new Map<string, number[]>();
	const recent = (address: string): number[] => (byAddress.get(address) ?? []).filter((at) => at > now() - WINDOW_MS);
	return {
		check(account, address) {
			const failures = recent(address);
			const addressWait = failures.length >= ADDRESS_LIMIT ? (failures[0] as number) + WINDOW_MS - now() : 0;
			const state = byAccount.get(account);
			const accountWait = state ? state.lastFailureAt + waitMs(state.failures) - now() : 0;
			const retryAfterMs = Math.max(addressWait, accountWait);
			return retryAfterMs > 0 ? { allowed: false, retryAfterMs } : { allowed: true };
		},
		fail(account, address) {
			const state = byAccount.get(account) ?? { failures: 0, lastFailureAt: 0 };
			byAccount.set(account, { failures: state.failures + 1, lastFailureAt: now() });
			byAddress.set(address, [...recent(address), now()]);
		},
		succeed(account) {
			byAccount.delete(account);
		},
	};
}
