// A Txn-Token carries the identity and authorization of one call chain
// inside one Trust Domain. If the token service signs tokens for a sandbox
// domain and a production domain with the same key, a workload that checks
// only the signature accepts a sandbox token in production, with whatever
// the sandbox granted. draft-ietf-oauth-transaction-tokens-11 section 9.2:
// "A Txn-Token MUST NOT be accepted outside the Trust Domain identified by
// the aud claim", and section 12.2: "Verify the aud claim identifies the
// Trust Domain of the workload".
//
//	claims.aud === options.trustDomain; // a string, one domain
//
// TODO:
//  1. In verifyTxnToken, refuse a token whose aud differs from this
//     workload's trust domain. An aud array is refused too: a Txn-Token is
//     bound to a single Trust Domain.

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

export interface Options {
	/** The token service's ES256 public key. */
	key: CryptoKey;
	/** The Trust Domain this workload belongs to. */
	trustDomain: string;
	now: () => number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

function json(segment: string): Record<string, unknown> | undefined {
	try {
		const value: unknown = JSON.parse(decoder.decode(Uint8Array.fromBase64(segment, { alphabet: "base64url" })));
		return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
	} catch {
		return undefined;
	}
}

/** The claims of a valid Txn-Token, or undefined (section 12.2). */
export async function verifyTxnToken(token: string, options: Options): Promise<TxnClaims | undefined> {
	if (!COMPACT.test(token)) return undefined;
	const [header, payload, signature] = token.split(".") as [string, string, string];
	const head = json(header);
	// Section 9.1: typ "MUST be present and MUST have the value txntoken+jwt".
	if (head?.alg !== "ES256" || head.typ !== "txntoken+jwt") return undefined;
	const valid = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		options.key,
		Uint8Array.fromBase64(signature, { alphabet: "base64url" }),
		encoder.encode(`${header}.${payload}`),
	);
	if (!valid) return undefined;
	const claims = json(payload);
	if (claims === undefined) return undefined;
	if (typeof claims.exp !== "number" || claims.exp * 1000 <= options.now()) return undefined;
	if (claims.aud !== options.trustDomain) return undefined;
	if (typeof claims.txn !== "string" || typeof claims.sub !== "string" || typeof claims.scope !== "string") return undefined;
	return claims as unknown as TxnClaims;
}
