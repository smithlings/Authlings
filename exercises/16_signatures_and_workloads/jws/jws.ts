// Compact JWS with ES256, shared by 06 to 08 in this chapter. JOSE is the
// subject of chapter 07, so signing and verifying are given here: the header
// must name ES256 and nothing else, and the signature is the raw r || s form
// WebCrypto produces. Not for production; use a JOSE library.

import { Buffer } from "node:buffer";

export type Json = Record<string, unknown>;

export interface Jws {
	header: Json;
	payload: Json;
}

export function b64url(data: string | Uint8Array): string {
	return Buffer.from(data).toString("base64url");
}

export async function signJws(header: Json, payload: Json, privateKey: CryptoKey): Promise<string> {
	const input = `${b64url(JSON.stringify({ alg: "ES256", ...header }))}.${b64url(JSON.stringify(payload))}`;
	const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(input));
	return `${input}.${b64url(new Uint8Array(signature))}`;
}

function decode(segment: string): Json | undefined {
	try {
		const value: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
		return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : undefined;
	} catch {
		return undefined;
	}
}

/** The header and payload of a compact JWS whose ES256 signature verifies, otherwise undefined. */
export async function verifyJws(token: string, publicKey: CryptoKey): Promise<Jws | undefined> {
	const parts = token.split(".");
	if (parts.length !== 3) return undefined;
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = parts;
	const header = decode(encodedHeader);
	const payload = decode(encodedPayload);
	if (!header || !payload || header.alg !== "ES256") return undefined;
	const valid = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		publicKey,
		Buffer.from(encodedSignature, "base64url"),
		new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
	);
	return valid ? { header, payload } : undefined;
}
