import assert from "node:assert/strict";
import { test } from "node:test";
import { createService } from "./password_change.ts";

export const shipped_failure = "other sessions must end";

const email = "amara@example.com";

test("a session opened with the old password ends when the password changes", () => {
	const service = createService();
	service.register(email, "the old passphrase 1");
	const attacker = service.login(email, "the old passphrase 1") ?? "";
	const owner = service.login(email, "the old passphrase 1") ?? "";
	assert.equal(service.changePassword(owner, "the old passphrase 1", "a new passphrase 2"), true);
	assert.equal(
		service.whoami(attacker),
		undefined,
		"other sessions must end after a password change (Sudhodanan and Paverd 6.2.2, ASVS 5.0 7.4.3)",
	);
});

test("the session that made the change stays signed in", () => {
	const service = createService();
	service.register(email, "the old passphrase 1");
	const owner = service.login(email, "the old passphrase 1") ?? "";
	service.changePassword(owner, "the old passphrase 1", "a new passphrase 2");
	assert.equal(service.whoami(owner), email);
});

test("sessions of other users are untouched", () => {
	const service = createService();
	service.register(email, "the old passphrase 1");
	service.register("chen@example.org", "chens passphrase 3");
	const other = service.login("chen@example.org", "chens passphrase 3") ?? "";
	const owner = service.login(email, "the old passphrase 1") ?? "";
	service.changePassword(owner, "the old passphrase 1", "a new passphrase 2");
	assert.equal(service.whoami(other), "chen@example.org");
});

test("the new password works and the old one does not", () => {
	const service = createService();
	service.register(email, "the old passphrase 1");
	const owner = service.login(email, "the old passphrase 1") ?? "";
	service.changePassword(owner, "the old passphrase 1", "a new passphrase 2");
	assert.equal(service.login(email, "the old passphrase 1"), undefined);
	assert.notEqual(service.login(email, "a new passphrase 2"), undefined);
});

test("a wrong current password changes nothing", () => {
	const service = createService();
	service.register(email, "the old passphrase 1");
	const owner = service.login(email, "the old passphrase 1") ?? "";
	assert.equal(service.changePassword(owner, "a guess", "a new passphrase 2"), false);
	assert.notEqual(service.login(email, "the old passphrase 1"), undefined);
});
