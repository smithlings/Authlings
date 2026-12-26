// One master secret can feed many keys, but each key needs its own context.
// HKDF's `info` input names that context. Here the session-cookie key and the
// CSRF-token key are both derived from one master with an empty `info`, so
// they are the same key. A signup form hands out a CSRF token for any
// username typed into it, and that token is also a valid session cookie for
// that username: anything one key signs, the other accepts.
//
// RFC 5869 section 3.2: `info` "may prevent the derivation of the same keying
// material for different contexts".
//
//	hkdfSha256(master, SALT, utf8("v1 webhook"), 32);
//
// TODO:
//  1. Derive the session key and the CSRF key with different `info` strings.
import { createHmac, hkdfSync, timingSafeEqual } from "node:crypto";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

// HKDF-Extract and HKDF-Expand with SHA-256 (RFC 5869 section 2).
export function hkdfSha256(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
	return new Uint8Array(hkdfSync("sha256", ikm, salt, info, length));
}

export interface Keys {
	readonly sessionKey: Uint8Array;
	readonly csrfKey: Uint8Array;
}

const SALT = utf8("example.com v1");

export function deriveKeys(master: Uint8Array): Keys {
	return {
		sessionKey: hkdfSha256(master, SALT, utf8("authlings v1 session"), 32),
		csrfKey: hkdfSha256(master, SALT, utf8("authlings v1 csrf"), 32),
	};
}

const mac = (key: Uint8Array, subject: string): string => createHmac("sha256", key).update(subject).digest("base64url");

// The cookie a logged-in user holds: "alice.<mac>".
export function issueSession(keys: Keys, subject: string): string {
	return `${subject}.${mac(keys.sessionKey, subject)}`;
}

// The user a cookie belongs to, or undefined.
export function verifySession(keys: Keys, cookie: string): string | undefined {
	const at = cookie.lastIndexOf(".");
	if (at < 1) return undefined;
	const subject = cookie.slice(0, at);
	const presented = Buffer.from(cookie.slice(at + 1));
	const expected = Buffer.from(mac(keys.sessionKey, subject));
	return presented.length === expected.length && timingSafeEqual(presented, expected) ? subject : undefined;
}

// The token the signup form carries for the username typed into it.
export function issueCsrfToken(keys: Keys, username: string): string {
	return mac(keys.csrfKey, username);
}
