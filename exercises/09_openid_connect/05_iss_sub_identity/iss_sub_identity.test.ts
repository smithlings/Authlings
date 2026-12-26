import assert from "node:assert/strict";
import { test } from "node:test";
import { type Account, accountFor } from "./iss_sub_identity.ts";

export const shipped_failure = "nOAuth";

const tenant = "https://login.example.com/tenant-a/v2.0";
const attackerTenant = "https://login.example.com/tenant-m/v2.0";

function accountsWithAlice(): Account[] {
	return [{ id: "acct-1", issuer: tenant, sub: "u-alice", email: "alice@example.com" }];
}

test("a user who signs in again finds the same account", () => {
	const accounts = accountsWithAlice();
	const again = accountFor(accounts, { iss: tenant, sub: "u-alice", email: "alice@example.com" });
	assert.equal(again.id, "acct-1", "the same iss and sub is the same user");
	assert.equal(accounts.length, 1, "no second account for the same user");
});

test("a different sub that reports the victim's email gets its own account", () => {
	const accounts = accountsWithAlice();
	const attacker = accountFor(accounts, { iss: attackerTenant, sub: "u-mallory", email: "alice@example.com" });
	assert.notEqual(
		attacker.id,
		"acct-1",
		"nOAuth: the email is chosen by the user at the provider, so it must not select an account (OpenID Connect Core 1.0 section 5.7)",
	);
	assert.equal(accounts.length, 2, "the attacker's identity is a new user");
});

test("the same sub at another issuer is another user", () => {
	const accounts = accountsWithAlice();
	const other = accountFor(accounts, { iss: attackerTenant, sub: "u-alice", email: "someone@example.org" });
	assert.notEqual(other.id, "acct-1", "sub is only unique within its issuer (OpenID Connect Core 1.0 section 5.7)");
});

test("a user who changes their email keeps their account", () => {
	const accounts = accountsWithAlice();
	const renamed = accountFor(accounts, { iss: tenant, sub: "u-alice", email: "alice@example.org" });
	assert.equal(renamed.id, "acct-1", "the email is not the identity, so changing it does not make a new user");
	assert.equal(accounts.length, 1);
});
