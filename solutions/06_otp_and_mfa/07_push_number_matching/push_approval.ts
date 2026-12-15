// A bare "Approve?" push lets an attacker who has the password send prompts
// until the owner taps one. In September 2022 an attacker did this to an Uber
// contractor until the contractor accepted a request, then logged in (Uber,
// "Security update", 2022). With number matching the sign-in screen shows a
// number and the phone must receive it back.
// NIST SP 800-63B-4 section 3.1.3.1: the authenticator "SHALL accept a transfer of the
// secret from the primary channel and send it to the verifier over the secondary
// channel to associate the approval with the authentication transaction."
//
//	service.approve(id, "482913");   // what the phone sends after the owner types the number from the screen
//
// TODO:
//  1. Approve only when the number typed on the phone equals the one shown on the sign-in screen.
import crypto from "node:crypto";

const VALID_MS = 10 * 60 * 1000;

export interface PushService {
	/** Starts a sign-in: returns the id the push carries and the number the sign-in screen shows. */
	begin(account: string): { id: string; number: string };
	/** The phone's answer: the number the owner typed after tapping approve. */
	approve(id: string, typed: string): boolean;
	isApproved(id: string): boolean;
}

interface Attempt {
	number: string;
	expiresAt: number;
	state: "pending" | "approved" | "used";
}

export function createPushService(now: () => number): PushService {
	const attempts = new Map<string, Attempt>();
	return {
		begin() {
			const id = crypto.randomUUID();
			const number = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
			attempts.set(id, { number, expiresAt: now() + VALID_MS, state: "pending" });
			return { id, number };
		},
		approve(id, typed) {
			const attempt = attempts.get(id);
			if (attempt?.state !== "pending" || now() >= attempt.expiresAt) return false;
			if (!/^\d{6}$/.test(typed)) return false;
			if (!crypto.timingSafeEqual(Buffer.from(typed), Buffer.from(attempt.number))) return false;
			attempt.state = "approved";
			return true;
		},
		isApproved(id) {
			const attempt = attempts.get(id);
			return attempt?.state === "approved" && now() < attempt.expiresAt;
		},
	};
}
