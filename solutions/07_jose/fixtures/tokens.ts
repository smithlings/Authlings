// Token builders shared by the 07_jose tests. Every token is minted by hand
// with WebCrypto so the bytes on the wire stay visible. Not for production.

import { Buffer } from "node:buffer";

export type Json = Record<string, unknown>;
export type Signer = (input: Uint8Array<ArrayBuffer>) => Promise<Uint8Array<ArrayBuffer>>;

export const issuer = "https://auth.example.com";
export const audience = "https://api.example.com";
/** 2027-01-15T08:00:00Z, in milliseconds. */
export const start = 1_800_000_000_000;

export function b64url(data: string | Uint8Array): string {
	return Buffer.from(data).toString("base64url");
}

/** An object is serialized with JSON.stringify; a string is used as the JSON text itself. */
export function segment(value: Json | string): string {
	return b64url(typeof value === "string" ? value : JSON.stringify(value));
}

export function seconds(ms: number): number {
	return Math.floor(ms / 1000);
}

/** The claims of a valid access token issued at nowMs and living ten minutes. */
export function accessClaims(nowMs: number, extra: Json = {}): Json {
	const iat = seconds(nowMs);
	return { iss: issuer, aud: audience, sub: "user-4821", client_id: "s6BhdRkqt3", jti: crypto.randomUUID(), iat, exp: iat + 600, ...extra };
}

export function hmacSigner(key: CryptoKey): Signer {
	return async (input) => new Uint8Array(await crypto.subtle.sign("HMAC", key, input));
}

/** HMAC-SHA-256 with raw secret bytes, whatever they are: a PEM, a file, an empty JWKS "k". */
export async function secretSigner(secret: Uint8Array<ArrayBuffer>): Promise<Signer> {
	const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	return hmacSigner(key);
}

export function ecdsaSigner(privateKey: CryptoKey): Signer {
	return async (input) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, input));
}

export function rsaSigner(privateKey: CryptoKey): Signer {
	return async (input) => new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, input));
}

export async function sign(header: Json | string, claims: Json | string, signer: Signer): Promise<string> {
	const input = `${segment(header)}.${segment(claims)}`;
	const signature = await signer(new TextEncoder().encode(input));
	return `${input}.${b64url(signature)}`;
}

export function unsigned(header: Json | string, claims: Json | string, signature = ""): string {
	return `${segment(header)}.${segment(claims)}.${signature}`;
}

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * Another spelling of the same bytes: the last character carries bits past
 * the final byte (RFC 4648 section 3.5), and a loose decoder ignores them.
 */
export function respell(encoded: string): string {
	if (encoded.length % 4 === 0) throw new RangeError("a segment whose length is a multiple of 4 has no unused bits to change");
	const last = alphabet.indexOf(encoded.at(-1) ?? "");
	return `${encoded.slice(0, -1)}${alphabet[last ^ 1]}`;
}

/** Replaces segment index of a compact token. */
export function replaceSegment(token: string, index: number, value: string): string {
	const parts = token.split(".");
	parts[index] = value;
	return parts.join(".");
}

export function aesKey(): Promise<CryptoKey> {
	return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

/** A compact JWE with alg "dir" and enc "A256GCM" (RFC 7516 section 7.1, RFC 7518 section 5.3). */
export async function encryptDir(header: Json, plaintext: Uint8Array<ArrayBuffer>, key: CryptoKey): Promise<string> {
	const protectedHeader = segment({ alg: "dir", enc: "A256GCM", ...header });
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const additionalData = new TextEncoder().encode(protectedHeader);
	const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plaintext));
	const ciphertext = sealed.subarray(0, sealed.length - 16);
	const tag = sealed.subarray(sealed.length - 16);
	return [protectedHeader, "", b64url(iv), b64url(ciphertext), b64url(tag)].join(".");
}

export async function spkiPem(publicKey: CryptoKey): Promise<string> {
	const der = Buffer.from(await crypto.subtle.exportKey("spki", publicKey)).toString("base64");
	const lines = der.match(/.{1,64}/g) ?? [];
	return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
}

export function decodeClaims(token: string): Json {
	const payload = token.split(".")[1] ?? "";
	return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Json;
}
