import assert from "node:assert/strict";
import { test } from "node:test";
import { type Directory, login } from "./ldap_empty_password.ts";

export const shipped_failure = "an empty password must not log anyone in";

const alice = "uid=alice,ou=people,dc=example,dc=com";

// RFC 4513 section 5.1.2: a name and a zero-length password is an
// unauthenticated bind, and the server answers success.
const directory: Directory = {
	bind(dn, password) {
		if (password.length === 0) return true;
		return dn === alice && password === "correct horse";
	},
};

test("regression check: the right password logs in", () => {
	assert.equal(login(directory, alice, "correct horse"), true);
});

test("regression check: a wrong password is refused", () => {
	assert.equal(login(directory, alice, "wrong"), false);
});

test("an empty password must not log anyone in", () => {
	assert.equal(
		login(directory, alice, ""),
		false,
		"an empty password must not log anyone in: the bind succeeds anonymously (RFC 4513 sections 5.1.2 and 6.3.1)",
	);
});

test("an empty name and an empty password is the anonymous bind and logs no one in", () => {
	assert.equal(login(directory, "", ""), false, "the anonymous bind is not a login (RFC 4513 section 5.1.1)");
});
