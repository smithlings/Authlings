// Fresh WebCrypto keys, made when a test runs. No private key is committed to
// the repo, so secret scanners stay quiet and no exercise can depend on a
// particular key. Every key is extractable so a test can export it as a JWK
// and build the malformed or substituted keys the exercises refuse.
//
// Names follow the JOSE algorithm identifiers (RFC 7518 section 3.1, RFC 8037
// and RFC 9864 for Ed25519), which COSE (RFC 9053) also uses.

import type { webcrypto } from "node:crypto";

const usages: webcrypto.KeyUsage[] = ["sign", "verify"];

/** An HMAC-SHA-256 key with a 256-bit secret, the length RFC 7518 section 3.2 asks for as a minimum. */
export function hs256Key(): Promise<CryptoKey> {
	return crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: 256 }, true, usages);
}

/** An Ed25519 key pair (EdDSA, RFC 8032). */
export async function ed25519KeyPair(): Promise<webcrypto.CryptoKeyPair> {
	// @types/node 26 types a plain algorithm name as returning a key or a
	// pair. Ed25519 always returns a pair; check it instead of casting.
	const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, usages);
	if (pair instanceof CryptoKey) throw new TypeError("Ed25519 generateKey returned one key instead of a pair");
	return pair;
}

/** An ECDSA key pair on P-256, signed with SHA-256. */
export function es256KeyPair(): Promise<webcrypto.CryptoKeyPair> {
	return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, usages);
}

const rsa = { modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };

/** An RSASSA-PKCS1-v1_5 key pair with a 2048-bit modulus and SHA-256. */
export function rs256KeyPair(): Promise<webcrypto.CryptoKeyPair> {
	return crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", ...rsa }, true, usages);
}

/** An RSA-PSS key pair with a 2048-bit modulus and SHA-256. */
export function ps256KeyPair(): Promise<webcrypto.CryptoKeyPair> {
	return crypto.subtle.generateKey({ name: "RSA-PSS", ...rsa }, true, usages);
}
