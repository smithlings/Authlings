import assert from "node:assert/strict";
import { test } from "node:test";
import { createService } from "./account_linking.ts";

export const shipped_failure = "the pre-registered password must stop working";

const victim = "amara@example.com";

test("the pre-registered password must stop working once the real owner signs in with the IdP", () => {
	const service = createService();
	service.signUp(victim, "attacker-chosen-pw");
	const session = service.signInWithIdp(victim, true);
	assert.equal(session?.email, victim, "the IdP sign-in reaches the account for that address");
	assert.equal(
		service.login(victim, "attacker-chosen-pw"),
		false,
		"the pre-registered password must stop working: it was set before anyone proved the address (Sudhodanan and Paverd, 6.2.1)",
	);
});

test("an account whose address was confirmed keeps its password after an IdP link", () => {
	const service = createService();
	service.signUp(victim, "chosen-by-the-owner");
	service.confirmEmail(victim);
	service.signInWithIdp(victim, true);
	assert.equal(service.login(victim, "chosen-by-the-owner"), true);
});

test("an IdP that does not confirm the address links nothing", () => {
	const service = createService();
	service.signUp(victim, "attacker-chosen-pw");
	assert.equal(service.signInWithIdp(victim, false), undefined);
	assert.equal(service.accounts.get(victim)?.verified, false);
});

test("an IdP sign-in for a new address creates a verified account without a password", () => {
	const service = createService();
	const account = service.signInWithIdp("chen@example.org", true);
	assert.equal(account?.verified, true);
	assert.equal(account?.password, undefined);
});
