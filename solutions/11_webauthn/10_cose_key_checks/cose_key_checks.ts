// A COSE key names its algorithm (3), key type (1), curve (-1) and
// coordinates (-2, -3). The curve and the key type must agree with the
// algorithm before the coordinates are read as a key.
//
// Attack: algorithm confusion in a credential public key, an ES256 key that
// carries another curve. RFC 9053 section 7.1: "Applications MUST check that
// the curve and the key type are consistent and reject a key if they are
// not." WebAuthn Level 3 section 5.8.5: "Keys with algorithm -7 (ES256) MUST
// specify 1 (P-256) as the crv parameter".
//
//	const x = key.get(-2);
//
// TODO:
//  1. In coseKeyToJwk, refuse a key whose kty or crv is not the one its alg
//     requires (shapes has them).

import { toBase64url } from "#kit/authenticator.ts";
import { decodeCbor } from "#kit/cbor.ts";

export interface Jwk {
	kty: string;
	crv: string;
	x: string;
	y?: string;
}

const keyTypes: Record<number, string> = { 1: "OKP", 2: "EC" };
const curves: Record<number, string> = { 1: "P-256", 6: "Ed25519" };
// COSE alg -> the kty and crv it needs: RFC 9053 sections 2.1 and 2.2, WebAuthn Level 3 section 5.8.5.
const shapes: Record<number, { kty: number; crv: number }> = {
	[-7]: { kty: 2, crv: 1 },
	[-8]: { kty: 1, crv: 6 },
};

/** Turns a credential public key from the registration into a JWK that WebCrypto imports. */
export function coseKeyToJwk(cose: Uint8Array): Jwk {
	const key = decodeCbor(cose, { maxBytes: 1024 });
	if (!(key instanceof Map)) throw new Error("a COSE key is a CBOR map");
	const alg = key.get(3);
	const kty = key.get(1);
	const crv = key.get(-1);
	const x = key.get(-2);
	const y = key.get(-3);
	const shape = typeof alg === "number" ? shapes[alg] : undefined;
	if (shape === undefined) throw new Error("the COSE key has no supported alg");
	if (kty !== shape.kty || crv !== shape.crv) throw new Error("the key type and curve do not fit the algorithm");
	if (typeof kty !== "number" || typeof crv !== "number" || !(x instanceof Uint8Array)) throw new Error("the COSE key is incomplete");
	const jwk: Jwk = { kty: keyTypes[kty] ?? "", crv: curves[crv] ?? "", x: toBase64url(x) };
	if (kty === 2) {
		if (!(y instanceof Uint8Array)) throw new Error("an EC2 key needs y");
		jwk.y = toBase64url(y);
	}
	return jwk;
}
