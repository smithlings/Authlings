// An SD-JWT hides claims behind digests, and a Disclosure reveals one only
// if the issuer signed its digest. Digests with no Disclosure are decoys and
// are ignored. A verifier that merges every Disclosure it is sent lets the
// holder add claims, or change a value. RFC 9901 section 7.1 step 5: "If any
// Disclosure was not referenced by digest value in the Issuer-signed JWT
// (directly or recursively via other Disclosures), the SD-JWT MUST be
// rejected." A payload with one hidden claim (section 4.2.4.1):
//
//	{ "given_name": "Alice", "_sd": ["X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"] }
//
// TODO:
//  1. Add a claim from a Disclosure only when its digest is listed in _sd.
//     A listed digest with no Disclosure is a decoy: skip it.
//  2. Refuse the whole SD-JWT when any Disclosure's digest is not listed.
import { Buffer } from "node:buffer";
import { type Json, verifyJws } from "../jws/jws.ts";
import { digest } from "../sd_jwt/sd_jwt.ts";

type Disclosed = [name: string, value: unknown];

// A Disclosure is a base64url JSON array of three elements (RFC 9901 section 4.2.1).
function parseDisclosure(encoded: string): Disclosed | undefined {
	try {
		const array: unknown = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
		if (!Array.isArray(array) || array.length !== 3 || typeof array[0] !== "string") return undefined;
		const name: unknown = array[1];
		return typeof name === "string" && name !== "_sd" && name !== "..." ? [name, array[2]] : undefined;
	} catch {
		return undefined;
	}
}

// The processed payload of an SD-JWT without Key Binding, or undefined.
export async function verifySdJwt(sdJwt: string, issuerKey: CryptoKey): Promise<Json | undefined> {
	const [jwt = "", ...disclosures] = sdJwt.split("~");
	if (disclosures.pop() !== "") return undefined;
	const issuer = await verifyJws(jwt, issuerKey);
	if (!issuer) return undefined;
	const { _sd, _sd_alg, ...claims } = issuer.payload;
	if (_sd_alg !== undefined && _sd_alg !== "sha-256") return undefined;
	const byDigest = new Map<string, Disclosed>();
	for (const encoded of disclosures) {
		const parsed = parseDisclosure(encoded);
		if (!parsed) return undefined;
		byDigest.set(digest(encoded), parsed);
	}
	const referenced = new Set<string>();
	for (const entry of Array.isArray(_sd) ? _sd : []) {
		const found = typeof entry === "string" ? byDigest.get(entry) : undefined;
		if (!found) continue;
		if (Object.hasOwn(claims, found[0])) return undefined;
		claims[found[0]] = found[1];
		referenced.add(entry);
	}
	return referenced.size === byDigest.size ? claims : undefined;
}
