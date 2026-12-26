import assert from "node:assert/strict";
import { test } from "node:test";
import { attach, type Retrieval, sameSiteFlag } from "./samesite_default.ts";

export const shipped_failure = "a cookie with no SameSite attribute must stay off a cross-site POST";

// The attacker's page at https://attacker.invalid submits a form to https://bank.example.com/transfer.
const csrfPost: Retrieval = { site: "cross-site", method: "POST", topLevel: true };
const linkClick: Retrieval = { site: "cross-site", method: "GET", topLevel: true };
const hiddenImage: Retrieval = { site: "cross-site", method: "GET", topLevel: false };
const sameSitePost: Retrieval = { site: "same-site", method: "POST", topLevel: false };

test("a cookie set without SameSite is not sent on a cross-site POST", () => {
	assert.equal(
		attach(sameSiteFlag(undefined), csrfPost),
		false,
		'a cookie with no SameSite attribute must stay off a cross-site POST: "Default" is enforced like "Lax" (RFC 6265bis draft -22 section 5.8.3)',
	);
});

test("an unknown SameSite value also gets Default enforcement", () => {
	assert.equal(sameSiteFlag("Banana"), "Default", "unknown values become Default (RFC 6265bis draft -22 section 5.6.7)");
	assert.equal(attach(sameSiteFlag("Banana"), csrfPost), false, "Default is not None (RFC 6265bis draft -22 section 5.8.3)");
});

test("a Default cookie still goes on a cross-site link click, as Lax does", () => {
	assert.equal(attach("Default", linkClick), true, "a top-level GET is the Lax exception (RFC 6265bis draft -22 section 5.6.7.1)");
	assert.equal(attach("Default", hiddenImage), false, "a cross-site subresource gets no Lax or Default cookie");
});

test("every cookie goes on same-site requests", () => {
	for (const flag of ["Strict", "Lax", "None", "Default"] as const) {
		assert.equal(attach(flag, sameSitePost), true, `a ${flag} cookie is sent same-site`);
	}
});

test("None is sent cross-site and Strict never is", () => {
	assert.equal(attach(sameSiteFlag("none"), csrfPost), true, "SameSite=None opts back in to cross-site sending");
	assert.equal(attach(sameSiteFlag("STRICT"), linkClick), false, "Strict cookies stay off cross-site navigations");
});
