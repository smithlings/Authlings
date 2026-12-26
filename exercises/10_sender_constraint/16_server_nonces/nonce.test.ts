import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { hs256Key } from "#kit/keys.ts";
import { checkNonce, issueNonce } from "./nonce.ts";

export const shipped_failure = "a nonce older than 60 seconds must be refused";

const T0 = 1_800_000_000_000;
const ORIGIN = "https://api.example.com";

test("a nonce collected once cannot be used a day later", async () => {
	const clock = createClock(T0);
	const key = await hs256Key();
	const collected = await issueNonce(key, ORIGIN, clock.now);
	clock.advance(86_400_000);
	assert.equal(
		await checkNonce(collected, key, ORIGIN, clock.now),
		false,
		"a nonce older than 60 seconds must be refused: otherwise one visit makes proofs for ever (RFC 9449 section 11.2)",
	);
});

test("the age limit is 60 seconds, inclusive", async () => {
	const clock = createClock(T0);
	const key = await hs256Key();
	const nonce = await issueNonce(key, ORIGIN, clock.now);
	clock.advance(60_000);
	assert.equal(await checkNonce(nonce, key, ORIGIN, clock.now), true, "a nonce 60 seconds old is still inside the window");
	clock.advance(1_000);
	assert.equal(await checkNonce(nonce, key, ORIGIN, clock.now), false, "61 seconds is outside it");
});

test("a nonce dated in the future is refused", async () => {
	const clock = createClock(T0);
	const key = await hs256Key();
	const later = createClock(T0 + 3_600_000);
	const future = await issueNonce(key, ORIGIN, later.now);
	assert.equal(
		await checkNonce(future, key, ORIGIN, clock.now),
		false,
		"a server never issues a nonce from the future; one that says so was forged or replayed from a skewed peer",
	);
});

test("a nonce for another origin, another key, or a changed second is refused", async () => {
	const clock = createClock(T0);
	const key = await hs256Key();
	const nonce = await issueNonce(key, "https://photos.example.org", clock.now);
	assert.equal(
		await checkNonce(nonce, key, ORIGIN, clock.now),
		false,
		"nonces are accepted only by the server that issued them (RFC 9449 section 9)",
	);
	const mine = await issueNonce(key, ORIGIN, clock.now);
	assert.equal(await checkNonce(mine, await hs256Key(), ORIGIN, clock.now), false, "a nonce MACed with another key is not ours");
	const [second = "", mac = ""] = mine.split(".");
	assert.equal(await checkNonce(`${Number(second) + 1}.${mac}`, key, ORIGIN, clock.now), false, "changing the second must break the MAC");
});

test("a missing or malformed nonce is refused, and a fresh one accepted", async () => {
	const clock = createClock(T0);
	const key = await hs256Key();
	for (const nonce of [undefined, null, 17, "", ".", "1800000000.", "not-a-nonce"]) {
		assert.equal(
			await checkNonce(nonce, key, ORIGIN, clock.now),
			false,
			`${String(nonce)} is not a nonce: a proof without one is refused once nonces are in use (RFC 9449 section 11.3)`,
		);
	}
	assert.equal(
		await checkNonce(await issueNonce(key, ORIGIN, clock.now), key, ORIGIN, clock.now),
		true,
		"a nonce issued now must be accepted",
	);
});
