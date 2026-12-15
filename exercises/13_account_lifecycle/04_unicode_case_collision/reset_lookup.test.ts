import assert from "node:assert/strict";
import { test } from "node:test";
import { type Mail, requestReset } from "./reset_lookup.ts";

export const shipped_failure = "the reset mail goes to the stored address";

const stored = "mike@example.org";
const accounts = new Map([[stored.toUpperCase(), stored]]);
const collision = "m\u0131ke@example.org";

test("a dotless i upper-cases to the same key as the real address", () => {
	assert.equal(collision.toUpperCase(), stored.toUpperCase(), "the lookup collides, which is the premise of the attack");
	assert.notEqual(collision, stored);
});

test("the reset mail goes to the stored address", () => {
	const outbox: Mail[] = [];
	requestReset(accounts, outbox, collision);
	assert.deepEqual(
		outbox.map((mail) => mail.to),
		[stored],
		"the reset mail goes to the stored address and ignores the text typed (GitHub, 2019)",
	);
});

test("a different letter case reaches the stored address too", () => {
	const outbox: Mail[] = [];
	requestReset(accounts, outbox, "Mike@Example.org");
	assert.deepEqual(
		outbox.map((mail) => mail.to),
		[stored],
	);
});

test("an unknown address gets no mail", () => {
	const outbox: Mail[] = [];
	requestReset(accounts, outbox, "stranger@example.org");
	assert.equal(outbox.length, 0);
});
