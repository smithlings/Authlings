import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { attenuate, type Macaroon, mint, type StorageRequest, verify } from "./macaroon.ts";

export const shipped_failure = "a caveat the verifier cannot evaluate must fail";

const rootKey = randomBytes(32);
const start = Date.UTC(2026, 11, 14, 9, 0, 0);
const read235: StorageRequest = { operation: "read", chunk: 235, clientIp: "192.0.2.7" };

// Figure 4 of the paper, in this file's caveat syntax.
function forUser(): Macaroon {
	let m = mint(rootKey, "chunks-nonce-7f3a");
	m = attenuate(m, "operation == read");
	m = attenuate(m, `time < ${start + 3_600_000}`);
	return attenuate(m, "chunk == 235");
}

test("a macaroon is accepted for a request that satisfies every caveat", () => {
	assert.equal(verify(rootKey, forUser(), read235, createClock(start).now), true);
});

test("a read-only macaroon does not write", () => {
	assert.equal(verify(rootKey, forUser(), { ...read235, operation: "write" }, createClock(start).now), false);
});

test("a caveat cannot be removed", () => {
	const m = forUser();
	const stripped = { ...m, caveats: m.caveats.filter((c) => c !== "chunk == 235") };
	assert.equal(verify(rootKey, stripped, { ...read235, chunk: 236 }, createClock(start).now), false, "the chained HMAC no longer matches");
});

test("an expired macaroon is refused", () => {
	const clock = createClock(start);
	clock.advance(3_600_000);
	assert.equal(verify(rootKey, forUser(), read235, clock.now), false, "time < expiry no longer holds");
});

test("a caveat the verifier does not know is not skipped", () => {
	const pinned = attenuate(forUser(), "client_ip == 192.0.2.7");
	const fromElsewhere = { ...read235, clientIp: "198.51.100.66" };
	assert.equal(
		verify(rootKey, pinned, fromElsewhere, createClock(start).now),
		false,
		"a caveat the verifier cannot evaluate must fail, or the delegator's restriction is dropped (Macaroons section II.A)",
	);
});
