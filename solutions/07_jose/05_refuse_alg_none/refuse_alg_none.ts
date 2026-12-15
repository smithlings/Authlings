// An Unsecured JWS has alg "none" and an empty signature, so it proves
// nothing. A guard that compares "none" in one spelling while the dispatch
// lower-cases the name lets "nOnE" through (see the forge before this one).
// RFC 7518 section 3.6: "Implementations MUST NOT accept Unsecured JWSs by
// default". RFC 8725 section 3.2 asks for the same of applications. Compare
// the value the dispatch uses, not the raw header.
//
//	const name = header.alg.toLowerCase(); // use name in the check and the switch
//
// TODO:
//  1. Refuse a token whose alg is "none" in any letter case, whatever
//     signature it carries.

import { Buffer } from "node:buffer";

type Json = Record<string, unknown>;

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

export async function verifyJwt(token: string, key: CryptoKey): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", signature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	if (typeof header.alg !== "string" || header.alg.toLowerCase() === "none") return undefined;
	const claims = decodeSegment(encodedPayload);
	switch (header.alg.toLowerCase()) {
		// The table knows "none" for callers that opt in. This caller does not.
		case "none":
			return claims;
		case "hs256": {
			const mac = Buffer.from(signature, "base64url");
			const valid = await crypto.subtle.verify("HMAC", key, mac, encoder.encode(`${encodedHeader}.${encodedPayload}`));
			return valid ? claims : undefined;
		}
		default:
			return undefined;
	}
}
