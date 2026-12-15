import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { predictNext, SessionIdGenerator } from "./forge_predict_session_id.ts";

export const shipped_failure = "predicted from one observed ID";

// The server's seed is secret: a fresh 48-bit value from the CSPRNG.
const secretSeed = (): bigint => BigInt(`0x${randomBytes(6).toString("hex")}`);

test("the next session ID is predicted from one observed ID", () => {
	for (let round = 0; round < 3; round++) {
		const server = new SessionIdGenerator(secretSeed());
		const mine = server.next();
		const victims = server.next();
		assert.equal(
			predictNext(mine),
			victims,
			"the victim's session ID must be predicted from one observed ID: the generator hides only 16 bits of state (RFC 4086 section 6.1.3)",
		);
	}
});

test("the prediction keeps working along the sequence", () => {
	const server = new SessionIdGenerator(secretSeed());
	let seen = server.next();
	for (let i = 0; i < 3; i++) {
		const next = server.next();
		assert.equal(predictNext(seen), next, "each ID gives away the one after it");
		seen = next;
	}
});
