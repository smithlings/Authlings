import assert from "node:assert/strict";
import { test } from "node:test";
import { basicHeader, recoverCredentials } from "./forge_sniff_basic.ts";

export const shipped_failure = "the captured header gives up the password";

function capture(lines: readonly string[]): string {
	return [...lines, "", ""].join("\r\n");
}

test("the captured header gives up the password", () => {
	const request = capture([
		"GET /invoices HTTP/1.1",
		"Host: billing.example.com",
		`Authorization: ${basicHeader("ada", "Lovelace-1843-notes")}`,
		"Accept: application/json",
	]);
	assert.deepEqual(
		recoverCredentials(request),
		{ userId: "ada", password: "Lovelace-1843-notes" },
		"the captured header gives up the password: base64 is reversible by anyone without a key (RFC 7617 section 4)",
	);
});

test("a password with colons and non-ASCII text comes back whole", () => {
	const request = capture(["GET / HTTP/1.1", "Host: wiki.example.org", `authorization: ${basicHeader("grace", "k\u00f6ln:2024:dom")}`]);
	assert.deepEqual(
		recoverCredentials(request),
		{ userId: "grace", password: "k\u00f6ln:2024:dom" },
		"the captured header gives up the password, colons and all",
	);
});

test("a request without Basic credentials gives up nothing", () => {
	const request = capture(["GET / HTTP/1.1", "Host: wiki.example.org"]);
	assert.equal(recoverCredentials(request), undefined, "there is nothing to recover without an Authorization header");
});
