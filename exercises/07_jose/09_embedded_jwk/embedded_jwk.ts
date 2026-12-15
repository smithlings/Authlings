// I AM NOT DONE

// A JWS header may carry a "jwk": the public key for its own signature. A
// verifier that uses it checks the token against a key the token brought,
// so anyone can sign with their own key pair and pass (CVE-2018-0114,
// node-jose before 0.11.0). RFC 7515 section 10.3: "the key management
// technique employed to obtain public keys must authenticate the origin of
// the key". A key inside the message authenticates nothing.
//
//	await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
//
// TODO:
//  1. Verify with the key the service was configured with. The jwk header
//     parameter is never a key source.

import { Buffer } from "node:buffer";
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

export async function verifyJwt(token: string, trusted: webcrypto.JsonWebKey): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	if (header.alg !== "ES256") return undefined;
	const jwk = typeof header.jwk === "object" && header.jwk !== null ? (header.jwk as webcrypto.JsonWebKey) : trusted;
	const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	const valid = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		key,
		signature,
		encoder.encode(`${encodedHeader}.${encodedPayload}`),
	);
	return valid ? decodeSegment(encodedPayload) : undefined;
}
