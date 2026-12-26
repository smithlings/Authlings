// I AM NOT DONE

// The last character of a base64url segment can carry bits that decode to
// nothing, so one signature has several spellings, and a decoder that
// ignores the spare bits accepts all of them. A denylist keyed on the token
// string then misses the re-spelled copy of a revoked token. RFC 7515
// section 5.2 step 2 decodes "following the restriction that no line breaks,
// whitespace, or other additional characters have been used", and RFC 4648
// section 3.5 says decoders "MAY chose to reject an encoding if the pad bits
// have not been set to zero". A JWS has 3 segments and a JWE has 5.
//
//	Buffer.from(text, "base64url").toString("base64url") === text;
//
// TODO:
//  1. Refuse a token in which any segment, not only the first, is not the
//     canonical spelling of the bytes it decodes to.

import { Buffer } from "node:buffer";
import type { Json } from "../fixtures/tokens.ts";

const encoder = new TextEncoder();

function isCanonical(segment: string): boolean {
	return Buffer.from(segment, "base64url").toString("base64url") === segment;
}

/** The segments of a compact JWS (3) or JWE (5), or undefined for anything else. */
export function splitCompact(token: string): string[] | undefined {
	const segments = token.split(".");
	if (segments.length !== 3 && segments.length !== 5) return undefined;
	// The header is parsed next, so it is checked here.
	if (!isCanonical(segments[0] ?? "")) return undefined;
	return segments;
}

export async function verifyJws(token: string, key: CryptoKey, revoked: ReadonlySet<string>): Promise<Json | undefined> {
	if (revoked.has(token)) return undefined;
	const segments = splitCompact(token);
	if (segments?.length !== 3) return undefined;
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = segments;
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	if (!(await crypto.subtle.verify("HMAC", key, signature, encoder.encode(`${encodedHeader}.${encodedPayload}`)))) return undefined;
	return JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8")) as Json;
}
