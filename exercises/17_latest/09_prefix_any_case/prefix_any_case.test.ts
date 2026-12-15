import assert from "node:assert/strict";
import { test } from "node:test";
import { accept, parseSetCookie } from "./prefix_any_case.ts";

export const shipped_failure = "a miscapitalized prefix must get the prefix rules";

const store = (header: string, secure = true): boolean => accept(parseSetCookie(header), secure);

test("an attacker's miscapitalized __Secure- cookie without Secure is refused", () => {
	assert.equal(
		store("__SeCuRe-SID=evil", false),
		false,
		"a miscapitalized prefix must get the prefix rules, or a case-insensitive server reads it as __Secure-SID (RFC 6265bis draft -22 section 5.4)",
	);
});

// The two lists below are copied from RFC 6265bis draft -22 section 5.4.
test("every header the spec lists as rejected is rejected", () => {
	for (const header of [
		"__Secure-SID=12345; Domain=site.example",
		"__secure-SID=12345; Domain=site.example",
		"__SECURE-SID=12345; Domain=site.example",
		"__Host-SID=12345",
		"__host-SID=12345; Secure",
		"__host-SID=12345; Domain=site.example",
		"__HOST-SID=12345; Domain=site.example; Path=/",
		"__Host-SID=12345; Secure; Domain=site.example; Path=/",
		"__host-SID=12345; Secure; Domain=site.example; Path=/",
		"__HOST-SID=12345; Secure; Domain=site.example; Path=/",
	]) {
		assert.equal(store(header), false, `"${header}" must be rejected (RFC 6265bis draft -22 section 5.4)`);
	}
});

test("every header the spec lists as accepted is accepted from a secure origin", () => {
	for (const header of [
		"__Secure-SID=12345; Domain=site.example; Secure",
		"__secure-SID=12345; Domain=site.example; Secure",
		"__SECURE-SID=12345; Domain=site.example; Secure",
		"__Host-SID=12345; Secure; Path=/",
		"__host-SID=12345; Secure; Path=/",
		"__HOST-SID=12345; Secure; Path=/",
	]) {
		assert.equal(store(header), true, `"${header}" must be accepted (RFC 6265bis draft -22 section 5.4)`);
	}
});

test("a Secure cookie from a non-secure origin is refused", () => {
	assert.equal(store("__Host-SID=12345; Secure; Path=/", false), false, "section 5.7 step 13");
});

test("a cookie without a prefix has no extra rules", () => {
	assert.equal(store("theme=dark", false), true, "plain cookies are unchanged");
	assert.equal(store("Secure-SID=12345", false), true, "the prefix includes the two leading underscores");
});
