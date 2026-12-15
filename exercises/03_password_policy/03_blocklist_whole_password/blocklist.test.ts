import assert from "node:assert/strict";
import { test } from "node:test";
import { checkBlocklist } from "./blocklist.ts";

export const shipped_failure = "entire password";

const section = "NIST SP 800-63B-4 section 3.1.1.2";
const list: ReadonlySet<string> = new Set(["password", "letmein", "qwertyuiop", "iloveyou"]);
const context = { username: "amara", service: "example" };

test("a listed password is refused with a reason, in any letter case", () => {
	for (const attempt of ["password", "PassWord", "letmein", "qwertyuiop"]) {
		const verdict = checkBlocklist(attempt, context, list);
		assert.equal(verdict.ok, false, `${attempt} is on the blocklist (${section})`);
		assert.match(verdict.ok ? "" : verdict.reason, /blocklist/, "the reason for rejection is given");
	}
});

test("a passphrase that merely contains a listed word is accepted", () => {
	for (const attempt of ["purple password sunrise lantern", "my letmein is long and odd", "iloveyou2much4words"]) {
		assert.deepEqual(
			checkBlocklist(attempt, context, list),
			{ ok: true },
			`the entire password is compared, not substrings or words inside it (${section})`,
		);
	}
});

test("the username and the service name are refused as whole passwords, with reasons", () => {
	const user = checkBlocklist("Amara", context, list);
	assert.equal(user.ok, false, `a context-specific word is on the blocklist (${section})`);
	assert.match(user.ok ? "" : user.reason, /username/);
	const service = checkBlocklist("EXAMPLE", context, list);
	assert.equal(service.ok, false, `the service name is a context-specific word (${section})`);
	assert.match(service.ok ? "" : service.reason, /service/);
});

test("a passphrase that contains the username or the service name is accepted", () => {
	assert.deepEqual(checkBlocklist("amara walks by the river at dawn", context, list), { ok: true }, "only the entire password is compared");
	assert.deepEqual(checkBlocklist("an example of a long passphrase", context, list), { ok: true }, "only the entire password is compared");
});
