// "crit" lists header parameters that a recipient must understand to
// process the token, such as a rule the issuer attached. A recipient that
// does not know one of them cannot apply the rule, so it must not accept
// the token. RFC 7515 section 4.1.11: "If any of the listed extension
// Header Parameters are not understood and supported by the recipient, then
// the JWS is invalid." The RFC's own example is {"alg":"ES256","crit":["exp"],"exp":1363284000}.
//
//	["a", "b"].every((name) => name === "a"); // false
//
// TODO:
//  1. Refuse a token whose crit is not a non-empty array of names that are
//     all in options.understood. A token without crit is unaffected.

import { Buffer } from "node:buffer";

type Json = Record<string, unknown>;

export interface Options {
	/** The extension header parameters this service implements. */
	understood: readonly string[];
	audience: string;
}

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

function understands(crit: unknown, understood: readonly string[]): boolean {
	return Array.isArray(crit) && crit.length > 0 && crit.every((name) => typeof name === "string" && understood.includes(name));
}

export async function verifyJwt(token: string, key: CryptoKey, options: Options): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	if (header.alg !== "HS256") return undefined;
	if (header.crit !== undefined && !understands(header.crit, options.understood)) return undefined;
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	if (!(await crypto.subtle.verify("HMAC", key, signature, encoder.encode(`${encodedHeader}.${encodedPayload}`)))) return undefined;
	const claims = decodeSegment(encodedPayload);
	return claims.aud === options.audience ? claims : undefined;
}
