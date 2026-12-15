// One issuer signs many kinds of JWT with one key: access tokens, refresh
// tokens, ID tokens. A resource server that checks only the signature takes
// an ID token or a refresh token as an access token (cross-JWT confusion).
// RFC 9068 section 4: "The resource server MUST verify that the "typ" header
// value is "at+jwt" or "application/at+jwt" and reject tokens carrying any
// other value." RFC 8725 section 3.12 asks for validation rules that are
// "mutually exclusive, rejecting JWTs of the wrong kind".
//
//	["at+jwt", "application/at+jwt"].includes(header.typ);
//
// TODO:
//  1. Refuse a token whose typ header is missing or is not one of the two
//     access token values.

import { Buffer } from "node:buffer";
import type { Json } from "../fixtures/tokens.ts";

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

export async function verifyAccessToken(token: string, key: CryptoKey): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	if (header.alg !== "HS256") return undefined;
	if (header.typ !== "at+jwt" && header.typ !== "application/at+jwt") return undefined;
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	if (!(await crypto.subtle.verify("HMAC", key, signature, encoder.encode(`${encodedHeader}.${encodedPayload}`)))) return undefined;
	return decodeSegment(encodedPayload);
}
