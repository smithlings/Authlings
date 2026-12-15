// A workload in the middle of a call chain receives a Txn-Token in the
// Txn-Token header and decides whether to place an order. It applies every
// rule from the earlier exercises: one compact JWS (04), typ as a media
// type (03), an algorithm allowlist, aud for this Trust Domain (15), exp
// with a little clock skew, a txn seen once (16), and an order that matches
// tctx. Three of them are missing from this copy.
// draft-ietf-oauth-transaction-tokens-11 section 9.2: "A Txn-Token MUST NOT
// be accepted outside the Trust Domain identified by the aud claim"; section
// 13.2: a txn "seen before would be declined".
//
//	seen.has(txn); // before recording it
//
// TODO:
//  1. Compare typ as a media type: "txntoken+jwt", "application/txntoken+jwt"
//     and any letter case of them are the same type (03).
//  2. Refuse a token whose aud is not deps.trustDomain (15).
//  3. Decline a txn that deps.seen already holds (16). The code already
//     records it until exp plus the skew.

export const SKEW_SECONDS = 30;

export interface Deps {
	/** The token service's ES256 public key. */
	key: CryptoKey;
	/** The Trust Domain this workload belongs to. */
	trustDomain: string;
	now: () => number;
	/** txn -> the second after which it may be forgotten. */
	seen: Map<string, number>;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

const refuse = (status: number, reason: string): Response => Response.json({ error: reason }, { status });

function json(segment: string): Record<string, unknown> | undefined {
	try {
		const value: unknown = JSON.parse(decoder.decode(Uint8Array.fromBase64(segment, { alphabet: "base64url" })));
		return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
	} catch {
		return undefined;
	}
}

/** POST /orders with a JSON body of action, ticker and quantity. */
export async function placeOrder(request: Request, deps: Deps): Promise<Response> {
	const token = request.headers.get("txn-token");
	// Section 12.1: the value "MUST be exactly one Txn-Token", so a list is not one.
	if (token === null || !COMPACT.test(token)) return refuse(401, "no Txn-Token");
	const [header, payload, signature] = token.split(".") as [string, string, string];
	const head = json(header);
	if (head?.alg !== "ES256") return refuse(401, "algorithm");
	const typ = typeof head.typ === "string" ? head.typ.toLowerCase() : "";
	if ((typ.includes("/") ? typ : `application/${typ}`) !== "application/txntoken+jwt") return refuse(401, "typ");
	const valid = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		deps.key,
		Uint8Array.fromBase64(signature, { alphabet: "base64url" }),
		encoder.encode(`${header}.${payload}`),
	);
	if (!valid) return refuse(401, "signature");
	const claims = json(payload);
	if (claims === undefined) return refuse(401, "claims");
	const { exp, txn, aud } = claims;
	if (typeof exp !== "number" || typeof txn !== "string") return refuse(401, "claims");
	if (aud !== deps.trustDomain) return refuse(401, "aud");
	const now = deps.now() / 1000;
	for (const [id, until] of deps.seen) {
		if (until <= now) deps.seen.delete(id);
	}
	if (exp + SKEW_SECONDS <= now) return refuse(401, "expired");
	if (deps.seen.has(txn)) return refuse(401, "replay");
	deps.seen.set(txn, exp + SKEW_SECONDS);
	const tctx: unknown = claims.tctx;
	const order: unknown = await request.json().catch(() => undefined);
	if (typeof order !== "object" || order === null || typeof tctx !== "object" || tctx === null) return refuse(403, "tctx");
	for (const field of ["action", "ticker", "quantity"]) {
		if ((order as Record<string, unknown>)[field] !== (tctx as Record<string, unknown>)[field])
			return refuse(403, `${field} does not match tctx`);
	}
	return Response.json({ placed: true, sub: claims.sub }, { status: 201 });
}
