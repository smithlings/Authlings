// I AM NOT DONE

// A JWK Set at a public jwks_uri holds public keys. A verifier that imports
// whatever kty it finds also imports an "oct" key, a shared secret, and any
// reader of that URL can then MAC tokens. OpenID Connect Discovery section 3:
// jwks_uri "contains the signing key(s) the RP uses to validate signatures
// from the OP". RFC 7517 section 9.2: "Private and symmetric keys MUST be
// protected from disclosure to unintended parties."
//
//	const importKey = importers[jwk.kty]; // undefined for a kty not listed
//
// TODO:
//  1. Import only asymmetric key types from the JWK Set. An "oct" key is
//     refused.

import { Buffer } from "node:buffer";
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;
export type Jwk = webcrypto.JsonWebKey & { kid?: string };

const encoder = new TextEncoder();

const importers: Record<string, ((jwk: Jwk) => Promise<CryptoKey>) | undefined> = {
	EC: (jwk) => crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]),
	oct: (jwk) => crypto.subtle.importKey("jwk", jwk, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]),
};

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

export async function verifyJwt(token: string, jwks: { keys: Jwk[] }): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	const jwk = jwks.keys.find((candidate) => candidate.kid === header.kid);
	const importKey = jwk?.kty === undefined ? undefined : importers[jwk.kty];
	if (jwk === undefined || importKey === undefined) return undefined;
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	const input = encoder.encode(`${encodedHeader}.${encodedPayload}`);
	try {
		const key = await importKey(jwk);
		const algorithm = header.alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : header.alg === "HS256" ? { name: "HMAC" } : undefined;
		if (algorithm === undefined || !(await crypto.subtle.verify(algorithm, key, signature, input))) return undefined;
		return decodeSegment(encodedPayload);
	} catch {
		return undefined;
	}
}
