// The algorithm in a JWS header is the attacker's to choose. A library that
// supports RS256 and HS256 and lets the token pick between them turns the
// RS256 public key into an HMAC secret (the forge before this one, CVE-2015-9235).
// The caller decides which algorithms it accepts. RFC 8725 section 3.1:
// libraries "MUST enable the caller to specify a supported set of algorithms
// and MUST NOT use any other algorithms when performing cryptographic operations".
//
//	options.algorithms.includes(alg); // true only for a name the caller listed
//
// TODO:
//  1. Look up the implementation only for an alg that is in
//     options.algorithms. Any other alg is refused before any key is used.

import { Buffer } from "node:buffer";

type Json = Record<string, unknown>;
type Check = (publicKeyPem: string, input: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>) => Promise<boolean>;

export interface Options {
	algorithms: readonly string[];
	issuer: string;
}

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

function derFromPem(pem: string): Uint8Array<ArrayBuffer> {
	const body = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
	return new Uint8Array(Buffer.from(body, "base64"));
}

/** What this library can do. Which of it a caller allows is the caller's decision. */
const implementations: Record<string, Check | undefined> = {
	RS256: async (pem, input, signature) => {
		const key = await crypto.subtle.importKey("spki", derFromPem(pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
		return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, input);
	},
	HS256: async (secret, input, signature) => {
		const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
		return crypto.subtle.verify("HMAC", key, signature, input);
	},
};

export async function verifyJwt(token: string, publicKeyPem: string, options: Options): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	const alg = header.alg;
	const check = typeof alg === "string" && options.algorithms.includes(alg) ? implementations[alg] : undefined;
	if (check === undefined) return undefined;
	const input = encoder.encode(`${encodedHeader}.${encodedPayload}`);
	if (!(await check(publicKeyPem, input, new Uint8Array(Buffer.from(encodedSignature, "base64url"))))) return undefined;
	const claims = decodeSegment(encodedPayload);
	return claims.iss === options.issuer ? claims : undefined;
}
