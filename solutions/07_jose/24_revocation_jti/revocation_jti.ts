// A JWT stays valid until exp unless the verifier keeps a list of revoked
// ids, so every token needs a jti, and the check must have an answer when
// the revocation store does not. A store that is down is not a store that
// says "not revoked": accepting then makes an outage the way to use a
// token that was revoked. RFC 7519 section 4.1.7: "The "jti" claim can be
// used to prevent the JWT from being replayed."
//
//	try { return !(await store.isRevoked(id)); } catch { return false; }
//
// TODO:
//  1. When the store throws, refuse the token. It fails closed.

import type { Json } from "../fixtures/tokens.ts";

export interface RevocationStore {
	isRevoked(jti: string): Promise<boolean>;
}

/** Whether a token whose signature and claims are already valid may be used. */
export async function isAccepted(claims: Json, store: RevocationStore): Promise<boolean> {
	const { jti } = claims;
	if (typeof jti !== "string" || jti === "") return false;
	try {
		return !(await store.isRevoked(jti));
	} catch {
		return false;
	}
}
