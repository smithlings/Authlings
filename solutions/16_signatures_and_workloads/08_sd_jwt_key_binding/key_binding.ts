// Key Binding makes a presentation single use: the holder signs a KB-JWT
// over this SD-JWT, for this verifier, in this transaction. A verifier that
// skips the nonce accepts a presentation captured from an earlier
// transaction, which anyone who recorded it can send again. RFC 9901 section
// 7.3 step 5f: "Determine that the Key Binding JWT is bound to the current
// transaction and was created for this Verifier (replay detection) by
// validating nonce and aud claims." The verifier hands out the nonce before
// the holder presents it.
//
//	{ "typ": "kb+jwt" } . { "iat": 1700000000, "aud": "...", "nonce": "...", "sd_hash": "..." }
//
// TODO:
//  1. Refuse a Key Binding JWT whose nonce is not expected.nonce, the value
//     this verifier issued for this transaction.
import crypto from "node:crypto";
import { type Json, verifyJws } from "../jws/jws.ts";
import { processSdJwt } from "../sd_jwt/sd_jwt.ts";

export interface Expected {
	issuerKey: CryptoKey;
	audience: string;
	nonce: string;
	maxAgeSeconds: number;
}

// The processed payload of an SD-JWT+KB (RFC 9901 section 7.3), or undefined.
export async function verifyPresentation(presentation: string, expected: Expected, now: () => number): Promise<Json | undefined> {
	const parts = presentation.split("~");
	const keyBindingJwt = parts.pop() ?? "";
	if (keyBindingJwt === "") return undefined;
	const sdJwtPart = `${parts.join("~")}~`;
	const claims = await processSdJwt(sdJwtPart, expected.issuerKey);
	const jwk = (claims?.cnf as Json | undefined)?.jwk;
	if (!claims || typeof jwk !== "object" || jwk === null) return undefined;
	const holderKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
	const keyBinding = await verifyJws(keyBindingJwt, holderKey);
	if (keyBinding?.header.typ !== "kb+jwt") return undefined;
	const { aud, iat, nonce, sd_hash } = keyBinding.payload;
	if (aud !== expected.audience || nonce !== expected.nonce) return undefined;
	if (typeof iat !== "number" || Math.abs(Math.floor(now() / 1000) - iat) > expected.maxAgeSeconds) return undefined;
	if (sd_hash !== crypto.createHash("sha256").update(sdJwtPart, "ascii").digest("base64url")) return undefined;
	return claims;
}
