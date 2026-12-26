import assert from "node:assert/strict";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { type Keys, verifyAccessToken } from "./signed_not_encrypted.ts";

export const shipped_failure = "a JWE anyone could make must not pass";

const encoder = new TextEncoder();
const b64 = (data: Uint8Array): string => data.toBase64({ alphabet: "base64url", omitPadding: true });
const b64json = (value: object): string => b64(encoder.encode(JSON.stringify(value)));

async function setup(): Promise<{ keys: Keys; issuerPrivate: CryptoKey; serverPublic: CryptoKey }> {
	const issuer = await es256KeyPair();
	const server = await crypto.subtle.generateKey(
		{ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
		false,
		["encrypt", "decrypt"],
	);
	return {
		keys: { issuer: issuer.publicKey, decryption: server.privateKey },
		issuerPrivate: issuer.privateKey,
		serverPublic: server.publicKey,
	};
}

async function signJws(claims: object, key: CryptoKey): Promise<string> {
	const input = `${b64json({ alg: "ES256", typ: "at+jwt" })}.${b64json(claims)}`;
	const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(input));
	return `${input}.${b64(new Uint8Array(signature))}`;
}

// What an attacker can do with nothing but the server's public key (RFC 7516 section 5.1).
async function encryptJwe(claims: object, serverPublic: CryptoKey): Promise<string> {
	const header = b64json({ alg: "RSA-OAEP-256", enc: "A256GCM", typ: "at+jwt" });
	const cek = crypto.getRandomValues(new Uint8Array(32));
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const encryptedKey = new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, serverPublic, cek));
	const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
	const sealed = new Uint8Array(
		await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv, additionalData: encoder.encode(header) },
			aes,
			encoder.encode(JSON.stringify(claims)),
		),
	);
	return [header, b64(encryptedKey), b64(iv), b64(sealed.subarray(0, -16)), b64(sealed.subarray(-16))].join(".");
}

const claims = { iss: "https://as.example.com", sub: "alice", aud: "https://api.example.com", scope: "invoices:read" };

test("an access token the issuer signed is accepted", async () => {
	const { keys, issuerPrivate } = await setup();
	assert.deepEqual(await verifyAccessToken(await signJws(claims, issuerPrivate), keys), claims, "a valid ES256 JWS must verify");
});

test("a JWE made with the server's public key is refused", async () => {
	const { keys, serverPublic } = await setup();
	const forged = await encryptJwe({ ...claims, sub: "admin", scope: "invoices:write" }, serverPublic);
	assert.equal(
		await verifyAccessToken(forged, keys),
		undefined,
		"a JWE anyone could make must not pass as a signed token (RFC 8725bis draft -10 sections 2.3 and 3.3, CVE-2023-51774)",
	);
});

test("a JWS signed by another key is refused", async () => {
	const { keys } = await setup();
	const other = await es256KeyPair();
	assert.equal(await verifyAccessToken(await signJws(claims, other.privateKey), keys), undefined, "the issuer's signature is required");
});
