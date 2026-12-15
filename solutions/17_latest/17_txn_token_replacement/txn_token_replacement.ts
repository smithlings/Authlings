// A workload in the middle of a call chain can ask the token service for a
// replacement Txn-Token, to hand a downstream workload less than it holds.
// If the service builds the replacement from the request alone, a
// compromised workload asks for scope it never had and gets it signed
// (privilege escalation inside the Trust Domain). draft-ietf-oauth-
// transaction-tokens-11 section 13.15: a replacement "MUST NOT enable
// modification to asserted values that expand the scope of permitted
// actions", "MUST NOT modify txn, sub, and aud values", and "MUST NOT issue
// a new Txn-Token when the Txn-Token being replaced has expired".
//
//	requested.every((value) => held.has(value)); // a subset, never more
//
// TODO:
//  1. In replaceTxnToken, refuse a requested scope with any value that the
//     input token's scope does not hold.

export interface TxnClaims {
	iat: number;
	exp: number;
	aud: string;
	txn: string;
	sub: string;
	scope: string;
	tctx?: Record<string, unknown>;
	req_wl: string;
}

export interface ReplacementRequest {
	/** The space-separated scope the caller wants the replacement to carry. */
	scope: string;
	/** Values the caller asserts. They may be new, and may not change a value the input holds. */
	tctx?: Record<string, unknown>;
	/** Present only when the caller tries to change these, which is never allowed. */
	txn?: string;
	sub?: string;
	aud?: string;
}

const words = (scope: string): string[] => scope.split(" ").filter((word) => word !== "");

/** The claims for a replacement Txn-Token, or undefined when section 13.15 forbids it. */
export function replaceTxnToken(input: TxnClaims, request: ReplacementRequest, now: () => number): TxnClaims | undefined {
	if (input.exp * 1000 <= now()) return undefined;
	if ((request.txn ?? input.txn) !== input.txn || (request.sub ?? input.sub) !== input.sub || (request.aud ?? input.aud) !== input.aud)
		return undefined;
	const held = new Set(words(input.scope));
	const requested = words(request.scope);
	if (requested.length === 0 || !requested.every((value) => held.has(value))) return undefined;
	const tctx = { ...input.tctx };
	for (const [key, value] of Object.entries(request.tctx ?? {})) {
		// New values are allowed. A changed value could widen what the token permits.
		if (key in tctx && JSON.stringify(tctx[key]) !== JSON.stringify(value)) return undefined;
		tctx[key] = value;
	}
	return { ...input, iat: Math.floor(now() / 1000), scope: requested.join(" "), tctx };
}
