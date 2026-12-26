// I AM NOT DONE

// A proof's jti is written to the replay store, and the order of the checks
// decides who gets burned. RFC 9449 section 4.3 says the checks "may be
// performed in any order", so the order is yours to choose. Choose the
// store last: it is the only check that changes state.
//
// Attack: the attacker has seen the victim's proof and sends a copy with a
// broken signature first. A verifier that records the jti before verifying
// the signature has burned it, and the victim's genuine proof is refused as
// a replay. Garbage proofs with fresh jti values also fill the store.
//
//	await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, signed)
//
// TODO:
//  1. In acceptProof, move the replay record after the signature and
//     freshness checks, so only a proof that passed everything else is
//     written to the store.
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;

export interface ReplayStore {
	setIfAbsent(key: string, ttlSeconds: number): Promise<boolean>;
}

const decode = (segment: string): Json => JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;

async function sha256(text: string): Promise<string> {
	return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))).toString("base64url");
}

/** Accepts a P-256 proof once. Returns its claims, or throws. */
export async function acceptProof(proof: string, store: ReplayStore, now: () => number): Promise<Json> {
	const [rawHeader = "", rawPayload = "", rawSignature = ""] = proof.split(".");
	const header = decode(rawHeader);
	const claims = decode(rawPayload);
	if (header.typ !== "dpop+jwt" || header.alg !== "ES256") throw new Error("proof typ or alg refused");
	const { kty, crv, x, y } = header.jwk as webcrypto.JsonWebKey;
	if (typeof claims.jti !== "string") throw new Error("proof has no jti");

	const jkt = await sha256(JSON.stringify({ crv, kty, x, y }));
	if (!(await store.setIfAbsent(`${jkt}:${await sha256(claims.jti)}`, 66))) throw new Error("proof was already used");

	const key = await crypto.subtle.importKey("jwk", { kty, crv, x, y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
	const signed = new TextEncoder().encode(`${rawHeader}.${rawPayload}`);
	if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(rawSignature, "base64url"), signed))) {
		throw new Error("proof signature does not verify");
	}
	const age = now() / 1000 - Number(claims.iat);
	if (!(age <= 60 && age >= -5)) throw new Error("proof is not fresh");
	return claims;
}
