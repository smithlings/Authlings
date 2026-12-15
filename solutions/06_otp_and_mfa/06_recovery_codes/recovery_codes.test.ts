import assert from "node:assert/strict";
import { test } from "node:test";
import { issueRecoveryCodes, redeem } from "./recovery_codes.ts";

export const shipped_failure = "a recovery code works only once";

test("ten distinct codes of at least 64 bits are issued", () => {
	const { codes } = issueRecoveryCodes();
	assert.equal(codes.length, 10);
	assert.equal(new Set(codes).size, 10, "codes must differ from one another");
	for (const code of codes) {
		assert.ok(
			Buffer.from(code, "base64url").length * 8 >= 64,
			"a recovery code carries at least 64 random bits (NIST SP 800-63B-4 section 4.2.1.1)",
		);
	}
});

test("the store holds hashes, never the codes", () => {
	const { codes, store } = issueRecoveryCodes();
	for (const entry of store) {
		for (const code of codes) {
			assert.ok(!entry.includes(code), "a stored entry must not contain a code in the clear (NIST SP 800-63B-4 section 3.1.2.2)");
		}
	}
	assert.equal(store.size, codes.length);
});

test("a recovery code works only once", () => {
	const { codes, store } = issueRecoveryCodes();
	const [first] = codes;
	assert.ok(first);
	assert.equal(redeem(store, first), true, "a code from the sheet signs in");
	assert.equal(redeem(store, first), false, "a recovery code works only once (NIST SP 800-63B-4 section 3.1.2.2)");
});

test("using one code leaves the others working, and an unknown code is refused", () => {
	const { codes, store } = issueRecoveryCodes();
	const [first, second] = codes;
	assert.ok(first && second);
	redeem(store, first);
	assert.equal(redeem(store, second), true, "the other codes keep working");
	assert.equal(redeem(store, "AAAAAAAAAAAAAAAAAAAAAA"), false, "a code that was never issued is refused");
});
