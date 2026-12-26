import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { issue, keyBinding, present, publicJwk } from "../sd_jwt/sd_jwt.ts";
import { type Expected, verifyPresentation } from "./key_binding.ts";

export const shipped_failure = "a presentation from an earlier transaction must be refused";

const start = 1_800_000_000_000;
const audience = "https://verifier.example.com";
const plain = { iss: "https://issuer.example.com", sub: "user_42" };
const selective = { email: "alice@example.com" };

async function setup(): Promise<{
	expected: Expected;
	sdJwtPart: string;
	now: () => number;
	sign: (nonce: string, aud?: string) => Promise<string>;
}> {
	const issuerKeys = await es256KeyPair();
	const holderKeys = await es256KeyPair();
	const { jwt, disclosures } = await issue({ plain, selective, holderJwk: await publicJwk(holderKeys.publicKey) }, issuerKeys.privateKey);
	const sdJwtPart = present(jwt, [disclosures.email ?? ""]);
	const clock = createClock(start);
	const expected: Expected = { issuerKey: issuerKeys.publicKey, audience, nonce: "nonce-of-transaction-2", maxAgeSeconds: 300 };
	return {
		expected,
		sdJwtPart,
		now: clock.now,
		sign: (nonce, aud = audience) => keyBinding(sdJwtPart, { aud, nonce, iat: start / 1000 }, holderKeys.privateKey),
	};
}

test("a presentation from an earlier transaction is refused", async () => {
	const { expected, sdJwtPart, now, sign } = await setup();
	const captured = `${sdJwtPart}${await sign("nonce-of-transaction-1")}`;
	assert.equal(
		await verifyPresentation(captured, expected, now),
		undefined,
		"a presentation from an earlier transaction must be refused: the nonce must be the one this verifier issued for this transaction (RFC 9901 section 7.3 step 5f)",
	);
});

test("regression check: a presentation for the current transaction is accepted", async () => {
	const { expected, sdJwtPart, now, sign } = await setup();
	const claims = await verifyPresentation(`${sdJwtPart}${await sign(expected.nonce)}`, expected, now);
	assert.deepEqual(claims?.email, "alice@example.com", "the holder's presentation for this nonce and audience verifies");
});

test("regression check: a presentation made for another verifier is refused", async () => {
	const { expected, sdJwtPart, now, sign } = await setup();
	const forwarded = `${sdJwtPart}${await sign(expected.nonce, "https://other-verifier.example.org")}`;
	assert.equal(
		await verifyPresentation(forwarded, expected, now),
		undefined,
		"the aud claim names the verifier it was made for (RFC 9901 section 7.3 step 5f)",
	);
});

test("regression check: a Disclosure added after the holder signed is refused", async () => {
	const issuerKeys = await es256KeyPair();
	const holderKeys = await es256KeyPair();
	const { jwt, disclosures } = await issue(
		{ plain, selective: { email: "alice@example.com", phone_number: "+1-202-555-0101" }, holderJwk: await publicJwk(holderKeys.publicKey) },
		issuerKeys.privateKey,
	);
	const expected: Expected = { issuerKey: issuerKeys.publicKey, audience, nonce: "n-1", maxAgeSeconds: 300 };
	const signed = await keyBinding(
		present(jwt, [disclosures.email ?? ""]),
		{ aud: audience, nonce: "n-1", iat: start / 1000 },
		holderKeys.privateKey,
	);
	const widened = `${present(jwt, [disclosures.email ?? "", disclosures.phone_number ?? ""])}${signed}`;
	assert.equal(
		await verifyPresentation(widened, expected, createClock(start).now),
		undefined,
		"sd_hash covers the Disclosures that were presented (RFC 9901 section 4.3.1)",
	);
});

test("regression check: a Key Binding JWT signed by another key is refused", async () => {
	const { expected, sdJwtPart, now } = await setup();
	const thief = await es256KeyPair();
	const forged = await keyBinding(sdJwtPart, { aud: audience, nonce: expected.nonce, iat: start / 1000 }, thief.privateKey);
	assert.equal(
		await verifyPresentation(`${sdJwtPart}${forged}`, expected, now),
		undefined,
		"the key must be the holder key in the issuer's cnf claim (RFC 9901 section 4.3.2)",
	);
});

test("regression check: an SD-JWT without a Key Binding JWT is refused when binding is required", async () => {
	const { expected, sdJwtPart, now } = await setup();
	assert.equal(
		await verifyPresentation(sdJwtPart, expected, now),
		undefined,
		"the verifier's policy requires binding, whatever the holder sends (RFC 9901 section 7.3 step 2)",
	);
});

test("regression check: a Key Binding JWT older than the window is refused", async () => {
	const { expected, sdJwtPart, sign } = await setup();
	const clock = createClock(start);
	const presentation = `${sdJwtPart}${await sign(expected.nonce)}`;
	clock.advance(301_000);
	assert.equal(
		await verifyPresentation(presentation, expected, clock.now),
		undefined,
		"iat must be within an acceptable window (RFC 9901 section 7.3 step 5e)",
	);
});
