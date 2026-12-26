// I AM NOT DONE

// The JWS signature covers the characters that arrived, not the JSON they
// decode to. A verifier that re-serializes a segment (JSON.parse, then
// JSON.stringify) changes its bytes: every token whose issuer wrote other
// whitespace or key order fails, and a "normalizing" verifier is checking a
// token nobody signed. RFC 7518 section 3.2 computes the HMAC "using the
// received JWS Signing Input as the "text" value", and RFC 7515 section 2
// defines that input as ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' ||
// BASE64URL(JWS Payload)).
//
//	const [first, second] = "a.b.c".split(".");
//	new TextEncoder().encode(`${first}.${second}`);
//
// TODO:
//  1. Build the signing input from the two encoded segments as received.
//     The test checks it against the octets of RFC 7515 Appendix A.1.

import { Buffer } from "node:buffer";

// Tidies a segment so that two tokens with the same claims look the same.
function normalize(segment: string): string {
	const json = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
	return Buffer.from(JSON.stringify(json)).toString("base64url");
}

export function signingInput(token: string): Uint8Array<ArrayBuffer> {
	const [header, payload] = token.split(".");
	if (header === undefined || payload === undefined) throw new Error("a JWS has a header and a payload segment");
	return new TextEncoder().encode(`${normalize(header)}.${normalize(payload)}`);
}

export async function macHs256(token: string, key: CryptoKey): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.sign("HMAC", key, signingInput(token)));
}
