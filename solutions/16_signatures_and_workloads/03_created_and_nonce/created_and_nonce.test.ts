import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { hs256Key } from "#kit/keys.ts";
import { signRequest } from "../message_signatures/http_signature.ts";
import { verifyRequest } from "./created_and_nonce.ts";

export const shipped_failure = "the same nonce must be refused the second time";

const start = 1_800_000_000_000;
const policy = { keyid: "client-4821", required: ["@method", "@path", "@authority"], maxAgeSeconds: 300 };
const url = "https://api.example.com/transfers";

async function signedTransfer(key: CryptoKey, created: number, nonce?: string): Promise<Request> {
	return signRequest(url, { method: "POST", headers: { "content-type": "application/json" }, body: '{"amount":100}' }, key, {
		components: ["@method", "@path", "@authority"],
		keyid: policy.keyid,
		created,
		...(nonce === undefined ? {} : { nonce }),
	});
}

test("a nonce is refused the second time it is seen", async () => {
	const key = await hs256Key();
	const clock = createClock(start);
	const seen = new Set<string>();
	const sent = await signedTransfer(key, start / 1000, "b3k2pp5k7z-50gnwp.yemd");
	assert.equal(await verifyRequest(sent.clone(), key, policy, seen, clock.now), true, "the first request verifies");
	clock.advance(2_000);
	assert.equal(
		await verifyRequest(sent.clone(), key, policy, seen, clock.now),
		false,
		"the same nonce must be refused the second time, so a captured request cannot be replayed (RFC 9421 section 7.2.2)",
	);
});

test("regression check: a different nonce from the same client is accepted", async () => {
	const key = await hs256Key();
	const clock = createClock(start);
	const seen = new Set<string>();
	assert.equal(
		await verifyRequest(await signedTransfer(key, start / 1000, "nonce-1"), key, policy, seen, clock.now),
		true,
		"the first nonce",
	);
	assert.equal(
		await verifyRequest(await signedTransfer(key, start / 1000, "nonce-2"), key, policy, seen, clock.now),
		true,
		"a fresh nonce is not a replay",
	);
});

test("regression check: a nonce is not used up by a request whose signature is wrong", async () => {
	const key = await hs256Key();
	const other = await hs256Key();
	const clock = createClock(start);
	const seen = new Set<string>();
	const forged = await signedTransfer(other, start / 1000, "nonce-1");
	assert.equal(await verifyRequest(forged, key, policy, seen, clock.now), false, "a signature from another key is refused");
	assert.equal(
		await verifyRequest(await signedTransfer(key, start / 1000, "nonce-1"), key, policy, seen, clock.now),
		true,
		"an attacker must not be able to burn a client's nonces with forged requests",
	);
});

test("regression check: a signature older than the window is refused", async () => {
	const key = await hs256Key();
	const clock = createClock(start);
	const sent = await signedTransfer(key, start / 1000, "nonce-1");
	clock.advance(301_000);
	assert.equal(
		await verifyRequest(sent, key, policy, new Set(), clock.now),
		false,
		"created bounds the age of a signature (RFC 9421 section 3.2.1)",
	);
});

test("regression check: a signature dated in the future is refused", async () => {
	const key = await hs256Key();
	const clock = createClock(start);
	const sent = await signedTransfer(key, start / 1000 + 60, "nonce-1");
	assert.equal(
		await verifyRequest(sent, key, policy, new Set(), clock.now),
		false,
		"a created time ahead of the verifier's clock is not accepted",
	);
});

test("regression check: a signature without a nonce is refused", async () => {
	const key = await hs256Key();
	const clock = createClock(start);
	const sent = await signedTransfer(key, start / 1000);
	assert.equal(
		await verifyRequest(sent, key, policy, new Set(), clock.now),
		false,
		"this verifier requires a nonce so it can detect replay",
	);
});
