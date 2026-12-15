// People change a password because someone else may have it. If the old
// sessions stay valid, an attacker who signed in with the old password keeps
// their access after the change (the Unexpired Session attack, Sudhodanan and
// Paverd, USENIX Security 2022, whose section 6.2.2 advises to "Sign out all
// other sessions and invalidate all other authentication tokens for that
// account"). OWASP ASVS 5.0 requirement 7.4.3 asks for the option to
// terminate all other sessions after a password change.
//
//	for (const [id, owner] of carts) if (owner === buyer && id !== current) carts.delete(id);
//
// TODO:
//  1. After a successful password change, delete every other session of the
//     same user and keep the one that made the change.
import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";

export interface Service {
	register(email: string, password: string): void;
	login(email: string, password: string): string | undefined;
	whoami(sessionId: string): string | undefined;
	changePassword(sessionId: string, current: string, next: string): boolean;
}

interface Credential {
	salt: Buffer;
	hash: Buffer;
}

function derive(password: string, salt: Buffer): Credential {
	return { salt, hash: scryptSync(password, salt, 32) };
}

function matches(credential: Credential, password: string): boolean {
	return timingSafeEqual(credential.hash, scryptSync(password, credential.salt, 32));
}

export function createService(): Service {
	const credentials = new Map<string, Credential>();
	const sessions = new Map<string, string>();
	return {
		register(email, password) {
			credentials.set(email, derive(password, randomBytes(16)));
		},
		login(email, password) {
			const credential = credentials.get(email);
			if (credential === undefined || !matches(credential, password)) return undefined;
			const id = randomUUID();
			sessions.set(id, email);
			return id;
		},
		whoami(sessionId) {
			return sessions.get(sessionId);
		},
		changePassword(sessionId, current, next) {
			const email = sessions.get(sessionId);
			const credential = email === undefined ? undefined : credentials.get(email);
			if (email === undefined || credential === undefined || !matches(credential, current)) return false;
			credentials.set(email, derive(next, randomBytes(16)));
			for (const [id, owner] of sessions) if (owner === email && id !== sessionId) sessions.delete(id);
			return true;
		},
	};
}
