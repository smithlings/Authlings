// A reset link outlives the moment it was used: it stays in a mailbox, a
// proxy log and the browser history. If redeeming it leaves the record in
// place, anyone who finds the link later can set a new password.
// OWASP Forgot Password Cheat Sheet: a token must be "Single use and expire
// after an appropriate period."
//
//	const first = invites.delete(code); // true once, false after that
//
// TODO:
//  1. Make redeem remove the record when the token is accepted, so a second
//     redeem of the same token returns undefined.
import { createHash, randomBytes } from "node:crypto";

export interface ResetStore {
	issue(email: string): string;
	redeem(token: string): string | undefined;
	stored(): string[];
}

const lifetimeMs = 20 * 60 * 1000;

function digest(token: string): string {
	return createHash("sha256").update(token).digest("hex");
}

export function createResetStore(now: () => number): ResetStore {
	const records = new Map<string, { email: string; expiresAt: number }>();
	return {
		issue(email) {
			const token = randomBytes(32).toString("base64url");
			records.set(digest(token), { email, expiresAt: now() + lifetimeMs });
			return token;
		},
		redeem(token) {
			const record = records.get(digest(token));
			if (record === undefined || now() >= record.expiresAt) return undefined;
			records.delete(digest(token));
			return record.email;
		},
		stored() {
			return [...records.keys()];
		},
	};
}
