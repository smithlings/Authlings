import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify, type webcrypto } from "node:crypto";
import { test } from "node:test";
import fc from "fast-check";
import { ed25519KeyPair, es256KeyPair, hs256Key, ps256KeyPair, rs256KeyPair } from "./keys.ts";

const encoder = new TextEncoder();

test("hs256Key is a 256-bit HMAC-SHA-256 secret for sign and verify", async () => {
	const key = await hs256Key();
	assert.equal(key.type, "secret");
	assert.deepEqual(key.algorithm, { name: "HMAC", hash: { name: "SHA-256" }, length: 256 });
	assert.deepEqual([...key.usages].sort(), ["sign", "verify"]);
	assert.equal(key.extractable, true);
	const raw = await crypto.subtle.exportKey("raw", key);
	assert.equal(raw.byteLength, 32);
});

test("two calls to hs256Key give different secrets", async () => {
	const [a, b] = await Promise.all([hs256Key(), hs256Key()]);
	assert.notDeepEqual(new Uint8Array(await crypto.subtle.exportKey("raw", a)), new Uint8Array(await crypto.subtle.exportKey("raw", b)));
});

interface PairCase {
	name: string;
	make: () => Promise<webcrypto.CryptoKeyPair>;
	algorithm: object;
	sign: webcrypto.AlgorithmIdentifier | webcrypto.EcdsaParams | webcrypto.RsaPssParams;
	/** Arguments for node:crypto's verify, which reads the same signature through a different API. */
	node: { algorithm: string | null; dsaEncoding?: "ieee-p1363"; padding?: number; saltLength?: number };
	kty: string;
}

const RSA_PKCS1_PSS_PADDING = 6;
const exponent = new Uint8Array([1, 0, 1]);

const pairs: PairCase[] = [
	{
		name: "ed25519KeyPair",
		make: ed25519KeyPair,
		algorithm: { name: "Ed25519" },
		sign: { name: "Ed25519" },
		node: { algorithm: null },
		kty: "OKP",
	},
	{
		name: "es256KeyPair",
		make: es256KeyPair,
		algorithm: { name: "ECDSA", namedCurve: "P-256" },
		sign: { name: "ECDSA", hash: "SHA-256" },
		node: { algorithm: "sha256", dsaEncoding: "ieee-p1363" },
		kty: "EC",
	},
	{
		name: "rs256KeyPair",
		make: rs256KeyPair,
		algorithm: { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: exponent, hash: { name: "SHA-256" } },
		sign: { name: "RSASSA-PKCS1-v1_5" },
		node: { algorithm: "sha256" },
		kty: "RSA",
	},
	{
		name: "ps256KeyPair",
		make: ps256KeyPair,
		algorithm: { name: "RSA-PSS", modulusLength: 2048, publicExponent: exponent, hash: { name: "SHA-256" } },
		sign: { name: "RSA-PSS", saltLength: 32 },
		node: { algorithm: "sha256", padding: RSA_PKCS1_PSS_PADDING, saltLength: 32 },
		kty: "RSA",
	},
];

for (const c of pairs) {
	test(`${c.name} returns an extractable private and public key with the named algorithm`, async () => {
		const { privateKey, publicKey } = await c.make();
		assert.equal(privateKey.type, "private");
		assert.equal(publicKey.type, "public");
		assert.deepEqual(privateKey.algorithm, c.algorithm);
		assert.deepEqual(publicKey.algorithm, c.algorithm);
		assert.deepEqual(privateKey.usages, ["sign"]);
		assert.deepEqual(publicKey.usages, ["verify"]);
		assert.equal(privateKey.extractable, true);
		const jwk = await crypto.subtle.exportKey("jwk", privateKey);
		assert.equal(jwk.kty, c.kty);
		assert.ok(jwk.d !== undefined, "the private JWK carries d");
	});

	test(`${c.name} gives a fresh key on every call`, async () => {
		const [a, b] = await Promise.all([c.make(), c.make()]);
		const ja = await crypto.subtle.exportKey("jwk", a.publicKey);
		const jb = await crypto.subtle.exportKey("jwk", b.publicKey);
		assert.notDeepEqual(ja, jb);
	});

	test(`${c.name} signatures verify with WebCrypto and with node:crypto, and fail on a changed message`, async () => {
		const { privateKey, publicKey } = await c.make();
		const nodeKey = createPublicKey({ key: await crypto.subtle.exportKey("jwk", publicKey), format: "jwk" });
		await fc.assert(
			fc.asyncProperty(fc.uint8Array({ maxLength: 256 }), fc.nat(), async (message, at) => {
				const signature = new Uint8Array(await crypto.subtle.sign(c.sign, privateKey, message));
				assert.equal(await crypto.subtle.verify(c.sign, publicKey, signature, message), true);
				assert.equal(nodeVerify(c.node.algorithm, message, { key: nodeKey, ...c.node }, signature), true);
				const changed = new Uint8Array([...message, 0]);
				changed[at % changed.length]! ^= 1;
				assert.equal(await crypto.subtle.verify(c.sign, publicKey, signature, changed), false);
			}),
			{ numRuns: c.kty === "RSA" ? 20 : 100 },
		);
	});
}

test("an RSA key's modulus is 2048 bits", async () => {
	for (const make of [rs256KeyPair, ps256KeyPair]) {
		const { publicKey } = await make();
		const jwk = await crypto.subtle.exportKey("jwk", publicKey);
		assert.equal(Buffer.from(jwk.n!, "base64url").length, 256);
		assert.equal(jwk.e, "AQAB");
	}
});

test("an HMAC key signs and verifies, and refuses a changed message", async () => {
	const key = await hs256Key();
	const message = encoder.encode("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZGEifQ");
	const mac = await crypto.subtle.sign("HMAC", key, message);
	assert.equal(mac.byteLength, 32);
	assert.equal(await crypto.subtle.verify("HMAC", key, mac, message), true);
	assert.equal(await crypto.subtle.verify("HMAC", key, mac, encoder.encode("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJldmUifQ")), false);
});
