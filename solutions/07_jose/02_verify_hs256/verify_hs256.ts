// The MAC of a JWS covers the header segment as well as the payload. A MAC
// over the payload alone lets anyone holding one valid token swap its header
// (alg, typ, kid) and keep the signature: a refresh token becomes an access
// token. RFC 7515 section 2 defines the JWS Signing Input as
// "ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload))".
//
//	["a", "b", "c"].slice(1).join("."); // "b.c"
//
// TODO:
//  1. Make signingInput return the first two segments joined by a period.
//     Signing and verifying both go through it.

import { Buffer } from "node:buffer";

type Json = Record<string, unknown>;

const encoder = new TextEncoder();

function segment(value: Json): string {
	return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function signingInput(segments: readonly string[]): Uint8Array<ArrayBuffer> {
	return encoder.encode(segments.slice(0, 2).join("."));
}

export async function signHs256(header: Json, claims: Json, key: CryptoKey): Promise<string> {
	const segments = [segment(header), segment(claims)];
	const mac = await crypto.subtle.sign("HMAC", key, signingInput(segments));
	return [...segments, Buffer.from(mac).toString("base64url")].join(".");
}

export async function verifyHs256(token: string, key: CryptoKey): Promise<boolean> {
	const segments = token.split(".");
	if (segments.length !== 3) return false;
	const mac = Buffer.from(segments[2] ?? "", "base64url");
	return crypto.subtle.verify("HMAC", key, mac, signingInput(segments));
}
