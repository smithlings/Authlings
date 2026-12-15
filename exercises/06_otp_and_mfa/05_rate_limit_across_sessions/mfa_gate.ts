// I AM NOT DONE

// A 6-digit code has 10^6 values, which a script tries in minutes. Counting
// failures per login session does nothing when the attacker opens a new session
// after every few guesses: Microsoft allowed up to 10 failed attempts per session
// and sessions were unlimited, so after 24 sessions (about 70 minutes) the chance
// of a hit passed 50% (Oasis Security, "AuthQuake", 2024).
// RFC 4226 section 7.3: "The delay or lockout schemes MUST be across login sessions
// to prevent attacks based on multiple parallel guessing techniques."
//
//	failures.set(key, (failures.get(key) ?? 0) + 1);   // one counter per key
//
// TODO:
//  1. Count failed codes per account, so a new session starts with the account's count.
import { codesEqual, hotp, stepAt } from "./otp.ts";

/** Our own limit. NIST SP 800-63B-4 section 3.2.2 allows at most 100 consecutive failures. */
export const MAX_FAILURES = 10;

export type Outcome = "accepted" | "refused" | "locked";

export interface MfaGate {
	startSession(account: string): string;
	submit(sessionId: string, code: string): Outcome;
}

export function createMfaGate(secrets: ReadonlyMap<string, Buffer>, now: () => number): MfaGate {
	const sessions = new Map<string, string>();
	const failures = new Map<string, number>();
	let sessionCount = 0;
	return {
		startSession(account) {
			const id = `session-${++sessionCount}`;
			sessions.set(id, account);
			return id;
		},
		submit(sessionId, code) {
			const account = sessions.get(sessionId);
			const secret = account === undefined ? undefined : secrets.get(account);
			if (account === undefined || !secret) return "refused";
			const key = sessionId;
			if ((failures.get(key) ?? 0) >= MAX_FAILURES) return "locked";
			const step = stepAt(now());
			const match = [-1, 0, 1].some((offset) => codesEqual(code, hotp(secret, step + offset)));
			if (!match) {
				failures.set(key, (failures.get(key) ?? 0) + 1);
				return "refused";
			}
			failures.delete(key);
			return "accepted";
		},
	};
}
