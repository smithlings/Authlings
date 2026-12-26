// A Txn-Token is a bearer credential inside the Trust Domain: whoever holds
// a copy, from a log or a core dump, can present it again until it expires.
// Each token has a unique txn, so a workload can remember the txn values it
// accepted and decline a second use. draft-ietf-oauth-transaction-tokens-11
// section 13.2: "Requests to the same workload for which the txn value has
// been seen before would be declined", and the txn is stored "for the time
// window in which the Txn-Token would be accepted", so the record can be
// dropped at exp.
//
//	seen.has(claims.txn); // before accepting
//
// TODO:
//  1. In accept, decline a txn that is already recorded. The code already
//     records it and drops it after exp.

export interface ReplayGuard {
	/** True the first time a valid, unexpired Txn-Token's txn is seen, false for a repeat or an expired token. */
	accept(claims: { txn: string; exp: number }): boolean;
	/** How many txn values are remembered right now. */
	size(): number;
}

export function createReplayGuard(now: () => number): ReplayGuard {
	// txn -> exp in seconds. An entry is useless after exp, because the token is refused then anyway.
	const seen = new Map<string, number>();
	const prune = (): void => {
		for (const [txn, exp] of seen) {
			if (exp * 1000 <= now()) seen.delete(txn);
		}
	};
	return {
		accept(claims) {
			prune();
			if (claims.exp * 1000 <= now()) return false;
			if (seen.has(claims.txn)) return false;
			seen.set(claims.txn, claims.exp);
			return true;
		},
		size() {
			prune();
			return seen.size;
		},
	};
}
