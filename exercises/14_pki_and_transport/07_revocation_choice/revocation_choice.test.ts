import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptStatus, policy, type Status } from "./revocation_choice.ts";

export const shipped_failure = "soft-fail lets the attacker in";

const second = 1000;
const day = 86_400 * second;
const issued = Date.UTC(2026, 11, 1);
const ninetyDays = { notBefore: issued, notAfter: issued + 90 * day - second };

function answers(status: Status): () => Promise<Status> {
	return async () => status;
}

async function neverAsked(): Promise<Status> {
	throw new Error("a short-lived certificate needs no status fetch (Baseline Requirements 4.9.1.1)");
}

test("a status the attacker blocked is a refusal", async () => {
	assert.equal(
		await acceptStatus(ninetyDays, answers("unavailable")),
		false,
		"soft-fail lets the attacker in: whoever holds the stolen key also blocks the status fetch",
	);
	assert.equal(policy.whenStatusUnavailable, "reject");
});

test("a revoked certificate is refused and a good one accepted", async () => {
	assert.equal(await acceptStatus(ninetyDays, answers("revoked")), false);
	assert.equal(await acceptStatus(ninetyDays, answers("good")), true);
});

test("a certificate of at most 7 days needs no status", async () => {
	assert.equal(policy.shortLivedSeconds, 604_800, "7 days is 604,800 seconds (Baseline Requirements 1.6.1)");
	const sevenDays = { notBefore: issued, notAfter: issued + 7 * day - second };
	assert.equal(await acceptStatus(sevenDays, neverAsked), true);
});

test("one second more is no longer short-lived", async () => {
	const sevenDaysAndASecond = { notBefore: issued, notAfter: issued + 7 * day };
	assert.equal(
		await acceptStatus(sevenDaysAndASecond, answers("unavailable")),
		false,
		"notAfter is inside the period, so notBefore + 7 days is 604,801 seconds (Baseline Requirements 1.6.1)",
	);
});
