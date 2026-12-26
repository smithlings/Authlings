// Decoding a JWT reads claims. It proves nothing about who wrote them.
// WebCrypto's verify() returns false for a bad signature and does not
// throw, so a call whose result is dropped passes every forged token
// (the same gap sat behind many "signature not checked" JWT bugs). The type
// Verified<Claims> can only be made after a check, so a function that needs
// trusted claims cannot be handed decode()'s output. RFC 7519 section 7.2:
// "If any of the listed steps fail, then the JWT MUST be rejected".
//
//	if (!(await crypto.subtle.verify("HMAC", key, mac, input))) return undefined;
//
// TODO:
//  1. In verify(), refuse the token when the signature check fails, before
//     the Verified value is made.

import { Buffer } from "node:buffer";

export interface Claims {
	sub: string;
	scope: string;
}

declare const verifiedBrand: unique symbol;
export type Verified<T> = T & { readonly [verifiedBrand]: true };

const encoder = new TextEncoder();

/** Reads the claims. Nothing here says who wrote them. */
export function decode(token: string): Claims {
	const payload = token.split(".")[1] ?? "";
	return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Claims;
}

export async function verify(token: string, key: CryptoKey): Promise<Verified<Claims> | undefined> {
	const [header, payload, signature] = token.split(".");
	const mac = Buffer.from(signature ?? "", "base64url");
	const valid = await crypto.subtle.verify("HMAC", key, mac, encoder.encode(`${header}.${payload}`));
	if (!valid) return undefined;
	// The one place a Verified value is made.
	return decode(token) as Verified<Claims>;
}

export function subjectOf(claims: Verified<Claims>): string {
	return claims.sub;
}
