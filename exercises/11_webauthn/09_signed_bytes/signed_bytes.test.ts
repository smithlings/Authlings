import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAuthenticatorData, concat, FLAG, parseAttestationObject, parseAuthenticatorData, sha256 } from "#kit/authenticator.ts";
import { type CborValue, encodeCbor } from "#kit/cbor.ts";
import { ed25519KeyPair } from "#kit/keys.ts";
import { es256None } from "#kit/vectors/webauthn3.ts";
import { verifySignature } from "./signed_bytes.ts";

export const shipped_failure = "the hash must be taken over the clientDataJSON bytes as received";

const encoder = new TextEncoder();

/** An assertion for an Ed25519 key, over client data a client wrote its own way. */
async function signedWith(
	clientData: string,
): Promise<{ publicKey: Uint8Array<ArrayBuffer>; received: Parameters<typeof verifySignature>[1] }> {
	const pair = await ed25519KeyPair();
	const x = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
	const publicKey = encodeCbor(
		new Map<number, CborValue>([
			[1, 1],
			[3, -8],
			[-1, 6],
			[-2, x],
		]),
	);
	const authenticatorData = buildAuthenticatorData({
		rpIdHash: await sha256(encoder.encode("example.com")),
		flags: FLAG.UP | FLAG.UV,
		signCount: 0,
	});
	const clientDataJSON = encoder.encode(clientData);
	const signature = new Uint8Array(
		await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, concat(authenticatorData, await sha256(clientDataJSON))),
	);
	return { publicKey, received: { authenticatorData, clientDataJSON, signature } };
}

test("a signature over client data with reordered members and spaces verifies", async () => {
	const { publicKey, received } = await signedWith(
		'{ "origin": "https://example.com", "type": "webauthn.get", "challenge": "AAAA", "crossOrigin": false }',
	);
	assert.equal(
		await verifySignature(publicKey, received),
		true,
		"the hash must be taken over the clientDataJSON bytes as received: a client may order the members as it likes (WebAuthn Level 3 section 5.8.1)",
	);
});

test("a signature over client data with a member the server does not know verifies", async () => {
	const { publicKey, received } = await signedWith(
		'{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.com","crossOrigin":false,"extra":1.0}',
	);
	assert.equal(await verifySignature(publicKey, received), true, "unknown members are part of the signed bytes (section 5.8.1)");
});

test("one changed byte of client data fails", async () => {
	const { publicKey, received } = await signedWith(
		'{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.com","crossOrigin":false}',
	);
	const changed = received.clientDataJSON.slice();
	changed[12] = (changed[12] ?? 0) ^ 1;
	assert.equal(await verifySignature(publicKey, { ...received, clientDataJSON: changed }), false, "a changed byte must fail");
});

test("regression: the WebAuthn Level 3 section 16.2 assertion verifies", async () => {
	const { authData } = parseAttestationObject(Uint8Array.fromHex(es256None.registration.attestationObject), 4096);
	const publicKey = parseAuthenticatorData(authData).attestedCredentialData?.publicKey ?? new Uint8Array(0);
	const received = {
		authenticatorData: Uint8Array.fromHex(es256None.authentication.authenticatorData),
		clientDataJSON: Uint8Array.fromHex(es256None.authentication.clientDataJSON),
		signature: Uint8Array.fromHex(es256None.authentication.signature),
	};
	assert.equal(await verifySignature(publicKey, received), true, "the published example must verify");
});
