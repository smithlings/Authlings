import assert from "node:assert/strict";
import { test } from "node:test";
import { policy } from "./policy.ts";

export const shipped_failure = "15 characters";

const section = "NIST SP 800-63B-4 section 3.1.1.2";

test("a password used alone needs a minimum of 15 characters", () => {
	assert.equal(policy.minLengthAlone, 15, `a single-factor password needs a minimum of 15 characters (${section})`);
});

test("a password that is only one factor of several needs a minimum of 8 characters", () => {
	assert.equal(policy.minLengthWithMfa, 8, `with multi-factor the minimum is 8 characters (${section})`);
	assert.ok(policy.minLengthWithMfa < policy.minLengthAlone, "the shorter minimum is only for multi-factor use");
});

test("at least 64 characters are permitted", () => {
	assert.ok(policy.maxLength >= 64, `a verifier should permit a maximum of at least 64 characters, so passphrases fit (${section})`);
});

test("no composition rules are imposed", () => {
	assert.equal(policy.requireUppercase, false, `no mixture of character types may be required (${section})`);
	assert.equal(policy.requireDigit, false, `no mixture of character types may be required (${section})`);
	assert.equal(policy.requireSymbol, false, `no mixture of character types may be required (${section})`);
});

test("passwords are never changed on a schedule", () => {
	assert.equal(policy.rotationDays, null, `verifiers SHALL NOT require periodic changes (${section})`);
});

test("passwords are checked against a blocklist", () => {
	assert.equal(policy.checkBlocklist, true, `a prospective secret SHALL be compared against a blocklist (${section})`);
});

test("a change is forced when there is evidence of compromise", () => {
	assert.equal(policy.forceChangeOnCompromise, true, `a change SHALL be forced on evidence of compromise (${section})`);
});
