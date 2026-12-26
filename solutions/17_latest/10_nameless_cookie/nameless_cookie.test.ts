import assert from "node:assert/strict";
import { test } from "node:test";
import { cookieHeader, type Jar, receive } from "./nameless_cookie.ts";

export const shipped_failure = "a nameless cookie must not pass for __Host-sid";

test("a nameless cookie that mimics a __Host- cookie is ignored", () => {
	const jar: Jar = [];
	// Sent by http://shop.example.com, a page with no TLS that an attacker on the network can rewrite.
	receive(jar, "=__Host-sid=evil; Path=/", false);
	assert.equal(
		cookieHeader(jar, true),
		"",
		"a nameless cookie must not pass for __Host-sid, because it is sent as its bare value (RFC 6265bis draft -22 section 5.7 step 22, CVE-2022-40958)",
	);
});

test("the prefix in the value is matched in any case", () => {
	for (const header of ["=__secure-sid=evil", "=__HOST-sid=evil", "=__SeCuRe-sid=evil; Secure"]) {
		const jar: Jar = [];
		receive(jar, header, true);
		assert.equal(cookieHeader(jar, true), "", `"${header}" must be ignored (RFC 6265bis draft -22 section 5.7 step 22)`);
	}
});

test("the real __Host- cookie from a secure origin is stored and sent", () => {
	const jar: Jar = [];
	receive(jar, "__Host-sid=4f2a9c; Secure; Path=/", true);
	assert.equal(cookieHeader(jar, true), "__Host-sid=4f2a9c", "a correct __Host- cookie is accepted (section 4.1.3.2)");
});

test("a header with no equals sign is a nameless cookie, sent as its value", () => {
	const jar: Jar = [];
	receive(jar, "consent-given", false);
	assert.equal(
		cookieHeader(jar, false),
		"consent-given",
		'Set-Cookie: token creates the cookie ("", "token") (RFC 6265bis draft -22 Appendix A)',
	);
});

test("a cookie with neither name nor value is ignored", () => {
	const jar: Jar = [];
	receive(jar, "=", false);
	assert.equal(jar.length, 0, "section 5.7 step 2");
});

test("a named __Host- cookie from plain http is still refused", () => {
	const jar: Jar = [];
	receive(jar, "__Host-sid=evil; Path=/", false);
	assert.equal(cookieHeader(jar, true), "", "the __Host- prefix needs Secure (section 5.7 step 21)");
});
