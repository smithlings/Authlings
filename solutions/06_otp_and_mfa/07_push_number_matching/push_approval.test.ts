import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createPushService } from "./push_approval.ts";

export const shipped_failure = "an approval without the number on the sign-in screen";

const other = (number: string): string => (number === "000000" ? "000001" : "000000");

test("an approval without the number on the sign-in screen is refused", () => {
	const service = createPushService(createClock(1_800_000_000_000).now);
	const { id, number } = service.begin("amara@example.com");
	assert.equal(
		service.approve(id, other(number)),
		false,
		"an approval without the number on the sign-in screen must not sign anyone in: the attacker's prompt carries no number the owner can see (NIST SP 800-63B-4 section 3.1.3.1)",
	);
	assert.equal(service.approve(id, ""), false, "tapping approve with nothing typed is refused");
	assert.equal(service.isApproved(id), false);
});

test("a stream of prompts is never approved by guessing", () => {
	const service = createPushService(createClock(1_800_000_000_000).now);
	for (let i = 0; i < 20; i++) {
		const { id, number } = service.begin("amara@example.com");
		service.approve(id, other(number));
		assert.equal(service.isApproved(id), false, `prompt ${i + 1} stays unapproved while the owner has not seen its number`);
	}
});

test("the number from the sign-in screen approves, once", () => {
	const service = createPushService(createClock(1_800_000_000_000).now);
	const { id, number } = service.begin("amara@example.com");
	assert.equal(number.length, 6, "at least six decimal digits (NIST SP 800-63B-4 section 3.1.3.2)");
	assert.equal(service.approve(id, number), true);
	assert.equal(service.isApproved(id), true);
	assert.equal(service.approve(id, number), false, "an authentication secret is valid only once (NIST SP 800-63B-4 section 3.1.3.2)");
});

test("an approval after 10 minutes is refused", () => {
	const clock = createClock(1_800_000_000_000);
	const service = createPushService(clock.now);
	const { id, number } = service.begin("amara@example.com");
	clock.advance(10 * 60 * 1000);
	assert.equal(
		service.approve(id, number),
		false,
		"the authentication is invalid unless completed within 10 minutes (NIST SP 800-63B-4 section 3.1.3.2)",
	);
});
