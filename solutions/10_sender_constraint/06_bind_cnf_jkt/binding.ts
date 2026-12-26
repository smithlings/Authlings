// The authorization server put the thumbprint of the client's key in the
// token's `cnf.jkt`. The proof shows who holds a key. Only comparing the two
// makes the token useless to anyone without the client's private key. A
// token with no `cnf.jkt` is not bound at all, so the DPoP scheme refuses it.
//
// Attack: a stolen token used with a proof from the thief's own key, which
// the previous exercise got through. RFC 9449 section 6.1: jkt "MUST be the
// base64url encoding ... of the JWK SHA-256 Thumbprint (according to
// [RFC7638]) of the DPoP public key". Section 7.1: "The resource server MUST
// NOT grant access to the resource unless all checks are successful."
//
//	const cnf = tokenClaims.cnf as Record<string, unknown> | undefined;
//
// TODO:
//  1. In verifyRequest, refuse a token without a string cnf.jkt.
//  2. Refuse it unless cnf.jkt equals jwkThumbprint of the proof's jwk.
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;

const b64u = (data: string | ArrayBuffer): string =>
	Buffer.from(typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data)).toString("base64url");
const sha256 = async (text: string): Promise<string> => b64u(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
const decode = (segment: string): Json => JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;

/** RFC 7638 thumbprint of a P-256 public key, as in exercise 02. */
export function jwkThumbprint(jwk: Json): Promise<string> {
	return sha256(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
}

export interface Resource {
	origin: string;
	audience: string;
	issuer: string;
	issuerKey: CryptoKey;
	now: () => number;
}

async function verifyEs256(jws: string, key: CryptoKey): Promise<[Json, Json]> {
	const [h = "", p = "", s = ""] = jws.split(".");
	const ok = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		key,
		Buffer.from(s, "base64url"),
		new TextEncoder().encode(`${h}.${p}`),
	);
	if (!ok) throw new Error("signature does not verify");
	return [decode(h), decode(p)];
}

export async function verifyRequest(request: Request, resource: Resource): Promise<Json> {
	const token = /^DPoP (\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
	const dpop = request.headers.get("dpop");
	if (token === undefined || dpop === null) throw new Error("missing DPoP credentials");
	const now = resource.now() / 1000;

	const [tokenHeader, tokenClaims] = await verifyEs256(token, resource.issuerKey);
	if (tokenHeader.typ !== "at+jwt" || tokenClaims.iss !== resource.issuer || tokenClaims.aud !== resource.audience)
		throw new Error("token refused");
	if (typeof tokenClaims.exp !== "number" || tokenClaims.exp <= now) throw new Error("token expired");

	const proofHeader = decode(dpop.split(".")[0] ?? "");
	if (proofHeader.typ !== "dpop+jwt" || proofHeader.alg !== "ES256") throw new Error("proof typ or alg refused");
	const proofKey = await crypto.subtle.importKey(
		"jwk",
		proofHeader.jwk as webcrypto.JsonWebKey,
		{ name: "ECDSA", namedCurve: "P-256" },
		false,
		["verify"],
	);
	const [, proof] = await verifyEs256(dpop, proofKey);
	if (proof.htm !== request.method) throw new Error("htm mismatch");
	if (proof.htu !== `${resource.origin}${new URL(request.url).pathname}`) throw new Error("htu mismatch");
	if (typeof proof.iat !== "number" || now - proof.iat > 60 || proof.iat - now > 5) throw new Error("proof is not fresh");
	if (proof.ath !== (await sha256(token))) throw new Error("ath mismatch");

	const cnf = tokenClaims.cnf as Json | undefined;
	if (typeof cnf?.jkt !== "string") throw new Error("access token is not DPoP-bound");
	if (cnf.jkt !== (await jwkThumbprint(proofHeader.jwk as Json))) throw new Error("access token is bound to another key");
	return tokenClaims;
}
