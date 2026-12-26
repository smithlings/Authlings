import assert from "node:assert/strict";
import { test } from "node:test";
import { createForgotHandler, type Mail } from "./forgot_password.ts";

export const shipped_failure = "two email values must be refused";

const origin = "https://app.example.com";
const victim = "amara@example.com";
const attacker = "mallory@attacker.invalid";

function forgot(body: string): Request {
	return new Request(`${origin}/forgot`, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body,
	});
}

function setup(): { handler: ReturnType<typeof createForgotHandler>; outbox: Mail[] } {
	const outbox: Mail[] = [];
	return { handler: createForgotHandler({ origin, outbox, accounts: new Set([victim]) }), outbox };
}

test("a form with two email values is refused and nothing is mailed", async () => {
	const { handler, outbox } = setup();
	const response = await handler(forgot(`email=${encodeURIComponent(victim)}&email=${encodeURIComponent(attacker)}`));
	assert.equal(
		response.status,
		400,
		"two email values must be refused: the reset link must not reach an address the account does not own (CVE-2023-7028)",
	);
	assert.deepEqual(
		outbox.map((mail) => mail.to),
		[],
		"no mail may leave for either address",
	);
});

test("the attacker's address first is refused the same way", async () => {
	const { handler, outbox } = setup();
	const response = await handler(forgot(`email=${encodeURIComponent(attacker)}&email=${encodeURIComponent(victim)}`));
	assert.equal(response.status, 400);
	assert.equal(outbox.length, 0);
});

test("one email value gets one mail", async () => {
	const { handler, outbox } = setup();
	const response = await handler(forgot(`email=${encodeURIComponent(victim)}`));
	assert.equal(response.status, 202);
	assert.deepEqual(
		outbox.map((mail) => mail.to),
		[victim],
	);
});
