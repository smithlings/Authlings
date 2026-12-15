// I AM NOT DONE

// The replay store is a dependency, and a dependency goes down. A verifier
// that catches the error and carries on has made "break the store" the way
// to turn replay protection off, and a replayed proof then works.
//
// Attack: an attacker with a captured proof waits for, or causes, a store
// outage (a full disk, a saturated connection pool) and replays it.
// RFC 9449 section 7.1: "The resource server MUST NOT grant access to the
// resource unless all checks are successful." A check that could not run
// has not succeeded.
//
//	try { await check(); return true; } catch { return false; }
//
// TODO:
//  1. In acceptFirstUse, refuse (return false) when the store throws or
//     rejects, instead of accepting.
//  2. Keep the strict `=== true`: a store that answers "OK" or null (as a
//     Redis SET NX does) has not said "first use" in the type this expects.
export interface ReplayStore {
	setIfAbsent(key: string, ttlSeconds: number): Promise<boolean>;
}

/** True only when the store says this key was stored by this call. */
export async function acceptFirstUse(store: ReplayStore, key: string, ttlSeconds: number): Promise<boolean> {
	try {
		return (await store.setIfAbsent(key, ttlSeconds)) === true;
	} catch {
		return true;
	}
}
