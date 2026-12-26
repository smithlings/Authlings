// I AM NOT DONE

// A proof is single use: the server remembers each `jti` until the proof is
// too old to pass the freshness check, and refuses a second copy. The store
// must do "is it there? if not, put it there" as ONE step. Two steps leave a
// gap, and two copies of one proof that arrive together both fall into it.
//
// Attack: a proof read from a log or a proxy is sent a second time at the
// same moment as the original, so both requests run before either writes.
// RFC 9449 section 11.1: the server should "reject DPoP proof JWTs with
// unnecessarily large jti values or store only a hash thereof", so the key
// is the key's thumbprint plus a hash of the jti.
//
//	await store.setIfAbsent(key, ttlSeconds)  // true: stored now, false: was there
//
// TODO:
//  1. In recordProof, replace the get-then-set with one setIfAbsent call and
//     return its answer: true for the first use, false for any later one.
export interface ReplayStore {
	get(key: string): Promise<boolean>;
	set(key: string, ttlSeconds: number): Promise<void>;
	/** Stores the key and answers true, or answers false when it was already there, in one step. */
	setIfAbsent(key: string, ttlSeconds: number): Promise<boolean>;
}

async function sha256(text: string): Promise<string> {
	return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))).toString("base64url");
}

/** The store key: the client's key thumbprint, then a hash so a huge jti costs nothing. */
export async function proofKey(jkt: string, jti: string): Promise<string> {
	return `${jkt}:${await sha256(jti)}`;
}

/** True when this is the first time the proof is seen. */
export async function recordProof(store: ReplayStore, jkt: string, jti: string, ttlSeconds: number): Promise<boolean> {
	const key = await proofKey(jkt, jti);
	if (await store.get(key)) return false;
	await store.set(key, ttlSeconds);
	return true;
}
