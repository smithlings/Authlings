import assert from "node:assert/strict";
import { test } from "node:test";
import { type Account, recover } from "./account_recovery.ts";

export const shipped_failure = "a security answer must not recover";

function account(): Account {
	return { password: "the old passphrase 1", issuedCode: "493017", maidenName: "Okafor" };
}

test("a security answer must not recover the account", () => {
	const victim = account();
	const accepted = recover(victim, { kind: "security_answer", value: "Okafor" }, "attacker-chosen-pw");
	assert.equal(
		accepted,
		false,
		"a security answer must not recover the account, even a correct one (ASVS 5.0 6.4.2, NIST SP 800-63B-4 section 4.2.1)",
	);
	assert.equal(victim.password, "the old passphrase 1", "the password stays as it was");
});

test("the issued code recovers the account", () => {
	const victim = account();
	assert.equal(recover(victim, { kind: "issued_code", value: "493017" }, "a new passphrase 2"), true);
	assert.equal(victim.password, "a new passphrase 2");
});

test("a wrong issued code does not recover the account", () => {
	const victim = account();
	assert.equal(recover(victim, { kind: "issued_code", value: "000000" }, "attacker-chosen-pw"), false);
	assert.equal(victim.password, "the old passphrase 1");
});
