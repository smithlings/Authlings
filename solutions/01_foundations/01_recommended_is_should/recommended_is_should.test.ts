import assert from "node:assert/strict";
import { test } from "node:test";
import { levelOf, omissionReview } from "./recommended_is_should.ts";

export const shipped_failure = "omitting state opens login CSRF";

// RFC 6749 section 4.1.1, the authorization request a "Log in with" client builds.
const authorizationRequest = [
	{ parameter: "response_type", keyword: "REQUIRED" },
	{ parameter: "client_id", keyword: "REQUIRED" },
	{ parameter: "redirect_uri", keyword: "OPTIONAL" },
	{ parameter: "scope", keyword: "OPTIONAL" },
	{ parameter: "state", keyword: "RECOMMENDED" },
];

test("leaving state out of an authorization request needs a written reason", () => {
	const state = authorizationRequest.find((p) => p.parameter === "state");
	assert.ok(state);
	assert.equal(
		omissionReview(state.keyword),
		"omit only with a written reason",
		"state is RECOMMENDED, which is SHOULD (RFC 2119 section 3); omitting state opens login CSRF (RFC 6749 section 10.12)",
	);
});

test("REQUIRED parameters cannot be omitted and OPTIONAL ones can", () => {
	for (const { parameter, keyword } of authorizationRequest) {
		if (keyword === "REQUIRED") assert.equal(omissionReview(keyword), "cannot omit", `${parameter} is REQUIRED (RFC 2119 section 1)`);
		if (keyword === "OPTIONAL") assert.equal(omissionReview(keyword), "free to omit", `${parameter} is OPTIONAL (RFC 2119 section 5)`);
	}
});

test("RECOMMENDED means SHOULD and NOT RECOMMENDED means SHOULD NOT", () => {
	assert.equal(levelOf("RECOMMENDED"), "should", "RECOMMENDED is the adjective form of SHOULD (RFC 2119 section 3)");
	assert.equal(levelOf("NOT RECOMMENDED"), "should not", "NOT RECOMMENDED is SHOULD NOT (RFC 2119 section 4)");
	assert.equal(levelOf("SHALL"), "must", "SHALL is MUST (RFC 2119 section 1)");
});

test("lowercase words are plain English, not key words", () => {
	assert.equal(levelOf("should"), undefined, "a lowercase should carries no RFC 2119 meaning (RFC 8174 section 2)");
	assert.equal(levelOf("Must"), undefined, "only all capitals carry RFC 2119 meaning (RFC 8174 section 2)");
	assert.equal(omissionReview("recommended"), "free to omit", "a lowercase word is not a requirement level (RFC 8174 section 2)");
});
