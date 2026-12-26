// A session ends for two reasons. The idle timeout ends it after a period with
// no requests. The absolute timeout ends it a fixed time after login, however
// busy it is, so a stolen ID that someone keeps using does not live for ever.
// Both are enforced on the server: the cookie's own expiry proves nothing.
// NIST SP 800-63B-4 section 2.2.3 (AAL2): "A definite reauthentication overall
// timeout SHALL be established, which SHOULD be no more than 24 hours at AAL2.
// The inactivity timeout SHOULD be no more than 1 hour."
//
//	if (now() - entry.createdAt >= limits.absoluteMs) { /* gone */ }
//
// TODO:
//  1. Make get refuse a session whose age has reached limits.absoluteMs, as
//     well as one idle for limits.idleMs, and forget it.
export interface Limits {
	idleMs: number;
	absoluteMs: number;
}

interface Entry {
	user: string;
	createdAt: number;
	lastSeen: number;
}

export interface SessionStore {
	create(user: string): string;
	get(id: string): string | undefined;
}

export function createSessionStore(now: () => number, limits: Limits): SessionStore {
	const entries = new Map<string, Entry>();
	return {
		create(user) {
			const id = crypto.randomUUID();
			entries.set(id, { user, createdAt: now(), lastSeen: now() });
			return id;
		},
		get(id) {
			const entry = entries.get(id);
			if (entry === undefined) return undefined;
			if (now() - entry.lastSeen >= limits.idleMs || now() - entry.createdAt >= limits.absoluteMs) {
				entries.delete(id);
				return undefined;
			}
			entry.lastSeen = now();
			return entry.user;
		},
	};
}
