import assert from "node:assert/strict";
import { test } from "node:test";
import { hasType } from "./typ_media_type.ts";

export const shipped_failure = "application/at+jwt is the same type as at+jwt";

test("the long form names the same type as the short form", () => {
	assert.equal(
		hasType({ alg: "ES256", typ: "application/at+jwt" }, "at+jwt"),
		true,
		'application/at+jwt is the same type as at+jwt: "application/" is prepended to a typ with no "/" (RFC 8725bis draft -10 section 3.11, RFC 9068 section 4)',
	);
});

test("media types compare without regard to case", () => {
	for (const typ of ["at+jwt", "AT+JWT", "Application/At+Jwt"]) {
		assert.equal(hasType({ typ }, "at+jwt"), true, `${typ} must match at+jwt: media types are case-insensitive (RFC 7515 section 4.1.9)`);
	}
});

test("other kinds of JWT are refused as access tokens", () => {
	for (const typ of ["JWT", "jwt", "application/jwt", "dpop+jwt", "application/dpop+jwt", "secevent+jwt", "text/at+jwt", "at+jwt+x", ""]) {
		assert.equal(
			hasType({ typ }, "at+jwt"),
			false,
			`typ ${JSON.stringify(typ)} names another kind of JWT and must be refused (RFC 8725bis draft -10 section 3.12)`,
		);
	}
});

test("a token without typ is not an access token", () => {
	assert.equal(hasType({ alg: "ES256" }, "at+jwt"), false, 'an access token must carry typ "at+jwt" (RFC 9068 section 4)');
	assert.equal(hasType({ typ: ["at+jwt"] }, "at+jwt"), false, "typ must be a string, so an array is refused (RFC 7515 section 4.1.9)");
});

test("the expected type may itself be given in long form", () => {
	assert.equal(hasType({ typ: "txntoken+jwt" }, "application/txntoken+jwt"), true, "both sides are compared as full media types");
});
