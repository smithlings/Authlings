// JWS helpers shared by the 09_openid_connect tests. Tokens are minted by hand
// with WebCrypto so the bytes stay visible. Not for production.

import { Buffer } from "node:buffer";

export type Json = Record<string, unknown>;

export function b64url(data: string | Uint8Array): string {
	return Buffer.from(data).toString("base64url");
}

/** Signs header.payload with ES256. WebCrypto returns the raw r and s values that JWS wants (RFC 7518 section 3.4). */
export async function signJwt(header: Json, claims: Json, privateKey: CryptoKey): Promise<string> {
	const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
	const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, Buffer.from(input));
	return `${input}.${b64url(new Uint8Array(signature))}`;
}

export function seconds(ms: number): number {
	return Math.floor(ms / 1000);
}
