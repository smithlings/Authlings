// A resource server reads an access token from the Authorization header,
// decodes it, checks the signature against the issuer's keys, and then
// reads the claims. Three of those steps are broken, each from an earlier
// exercise.
// RFC 6750 section 2.1: credentials = "Bearer" 1*SP b64token, where b64token
// is "1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="".
// RFC 7515 section 5.2 step 2: decode "following the restriction that no
// line breaks, whitespace, or other additional characters have been used".
// RFC 8259 section 4: "When the names within an object are not unique, the
// behavior of software that receives such an object is unpredictable."
//
//	/^Bearer +(\S+)$/i.exec('Bearer abc')?.[1]; // "abc"
//
// TODO:
//  1. bearerToken: accept one b64token after the scheme.
//  2. decode: refuse a segment that is not the canonical spelling of its bytes.
//  3. parseClaims: refuse a payload where an object repeats a member name
//     (memberNames in members.ts lists them).

import { Buffer } from "node:buffer";
import type { webcrypto } from "node:crypto";
import { memberNames } from "./members.ts";

type Json = Record<string, unknown>;
type Jwk = webcrypto.JsonWebKey & { kid?: string };

export interface Deps {
	keys: readonly Jwk[];
	now: () => number;
}

export const issuer = "https://auth.example.com";
export const audience = "https://api.example.com";

const encoder = new TextEncoder();

export function bearerToken(header: string | null): string | undefined {
	return /^Bearer +([A-Za-z0-9\-._~+/]+=*)$/i.exec(header ?? "")?.[1];
}

function decode(segment: string): Uint8Array<ArrayBuffer> {
	const bytes = new Uint8Array(Buffer.from(segment, "base64url"));
	if (Buffer.from(bytes).toString("base64url") !== segment) throw new Error("not the canonical spelling");
	return bytes;
}

function parseClaims(payload: Uint8Array): Json | undefined {
	const text = new TextDecoder().decode(payload);
	const claims: unknown = JSON.parse(text);
	const seen = new Set<string>();
	for (const { object, name } of memberNames(text)) {
		if (seen.has(`${object}:${name}`)) throw new Error("repeated member name");
		seen.add(`${object}:${name}`);
	}
	return typeof claims === "object" && claims !== null && !Array.isArray(claims) ? (claims as Json) : undefined;
}

async function verifySignature(token: string, keys: readonly Jwk[]): Promise<Json | undefined> {
	const segments = token.split(".");
	if (segments.length !== 3) return undefined;
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = segments;
	const header = JSON.parse(new TextDecoder().decode(decode(encodedHeader))) as Json;
	if (header.alg !== "ES256" || header.typ !== "at+jwt") return undefined;
	const jwk = keys.find((candidate) => candidate.kid === header.kid);
	if (jwk === undefined) return undefined;
	const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
	const valid = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		key,
		decode(encodedSignature),
		encoder.encode(`${encodedHeader}.${encodedPayload}`),
	);
	return valid ? parseClaims(decode(encodedPayload)) : undefined;
}

function unauthorized(): Response {
	return new Response(null, { status: 401, headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' } });
}

export async function authorize(request: Request, deps: Deps): Promise<Response> {
	const token = bearerToken(request.headers.get("Authorization"));
	if (token === undefined) return unauthorized();
	try {
		const claims = await verifySignature(token, deps.keys);
		if (claims === undefined || claims.iss !== issuer || claims.aud !== audience) return unauthorized();
		const t = Math.floor(deps.now() / 1000);
		if (typeof claims.exp !== "number" || !(t < claims.exp)) return unauthorized();
		return Response.json({ sub: claims.sub });
	} catch {
		return unauthorized();
	}
}
