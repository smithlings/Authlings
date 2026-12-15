// I AM NOT DONE

// "jku" and "x5u" are URLs in the token header. A verifier that fetches the
// one it is given makes two mistakes: it trusts keys the attacker hosts, and
// it sends a request from inside the network to an address the attacker
// picks (server-side request forgery). RFC 8725 section 3.10: "blindly
// following a "jku" (JWK set URL) or "x5u" (X.509 URL) header, which may
// contain an arbitrary URL, could result in server-side request forgery
// (SSRF) attacks".
//
//	const { keys } = await fetchJwks(jwksUri);
//
// TODO:
//  1. Fetch the JWK Set from the configured jwksUri only. A jku or x5u in
//     the header is never requested.

import { Buffer } from "node:buffer";
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;
type Jwk = webcrypto.JsonWebKey & { kid?: string };

export type FetchJwks = (url: string) => Promise<{ keys: Jwk[] }>;

export const jwksUri = "https://auth.example.com/.well-known/jwks.json";

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

export async function verifyJwt(token: string, fetchJwks: FetchJwks): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	if (header.alg !== "ES256") return undefined;
	const url = typeof header.jku === "string" ? header.jku : jwksUri;
	const { keys } = await fetchJwks(url);
	const jwk = keys.find((candidate) => candidate.kid === header.kid);
	if (jwk === undefined) return undefined;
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
