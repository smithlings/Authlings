import assert from "node:assert/strict";
import { test } from "node:test";
import { parseBearer } from "./strict_bearer.ts";

export const shipped_failure = "text after the token must be refused";

test("text after the token is refused", () => {
	for (const value of ["Bearer mF_9.B5f-4.1JqM extra", "Bearer a b", "Bearer abc "]) {
		assert.equal(parseBearer(value), undefined, `${JSON.stringify(value)}: text after the token must be refused (RFC 6750 section 2.1)`);
	}
});

test("two joined Authorization headers are refused", () => {
	for (const value of ["Bearer a, Bearer b", "Bearer a,b"]) {
		assert.equal(parseBearer(value), undefined, `${JSON.stringify(value)}: a comma is not a b64token character (RFC 6750 section 2.1)`);
	}
});

test("values the grammar does not produce are refused", () => {
	const refused = [
		"Bearer",
		"Bearer ",
		"Bearerabc",
		"Bearer\tabc",
		"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
		"Bearer a=b",
		"Bearer =abc",
		"Bearer t\u00f6ken",
		"",
	];
	for (const value of refused) {
		assert.equal(parseBearer(value), undefined, `${JSON.stringify(value)} must be refused (RFC 6750 section 2.1)`);
	}
});

test("the RFC 6750 example is accepted", () => {
	assert.equal(parseBearer("Bearer mF_9.B5f-4.1JqM"), "mF_9.B5f-4.1JqM", "the example of RFC 6750 section 2.1");
});

test("the scheme is matched in any letter case", () => {
	assert.equal(parseBearer("bearer mF_9.B5f-4.1JqM"), "mF_9.B5f-4.1JqM", "the auth-scheme is case-insensitive (RFC 9110 section 11.1)");
	assert.equal(parseBearer("BEARER mF_9.B5f-4.1JqM"), "mF_9.B5f-4.1JqM", "the auth-scheme is case-insensitive (RFC 9110 section 11.1)");
});

test("one or more spaces may follow the scheme", () => {
	assert.equal(parseBearer("Bearer   mF_9.B5f-4.1JqM"), "mF_9.B5f-4.1JqM", "the grammar says 1*SP (RFC 6750 section 2.1)");
});

test("padding is allowed at the end of the token", () => {
	assert.equal(parseBearer("Bearer YWJjZA=="), "YWJjZA==", 'b64token ends in *"=" (RFC 6750 section 2.1)');
});
