import assert from "node:assert/strict";
import { test } from "node:test";
import { htuMatches } from "./htu.ts";

export const shipped_failure = "a proof made for /accounts/4 must not pass on /accounts/42";

const request = "https://api.example.com/accounts/42";

test("a proof for a shorter path is refused on a longer one", () => {
	assert.equal(
		htuMatches("https://api.example.com/accounts/4", request),
		false,
		"a proof made for /accounts/4 must not pass on /accounts/42: htu is compared as a whole string (RFC 9449 section 4.3 check 9)",
	);
});

test("a proof for the bare origin is refused on every path", () => {
	for (const htu of ["https://api.example.com", "https://api.example.com/", "https://api.example.com/accounts"]) {
		assert.equal(htuMatches(htu, request), false, `${htu} must not cover ${request}`);
	}
});

test("a proof for a path that dot segments move elsewhere is refused", () => {
	assert.equal(
		htuMatches("https://api.example.com/accounts/42/../43", request),
		false,
		"/accounts/42/../43 is /accounts/43 (RFC 3986 section 6.2.2.3)",
	);
});

test("spellings RFC 3986 calls equivalent are accepted", () => {
	const equivalent = [
		"HTTPS://API.EXAMPLE.COM/accounts/42",
		"https://api.example.com:443/accounts/42",
		"https://api.example.com/accounts/./42",
		"https://api.example.com/%61ccounts/42",
		"https://api.example.com/accounts/42?page=2#top",
	];
	for (const htu of equivalent) {
		assert.equal(htuMatches(htu, request), true, `${htu} names the same resource as ${request} (RFC 3986 sections 6.2.2 and 6.2.3)`);
	}
});

test("escaped reserved characters stay escaped, with case-normalized hex digits", () => {
	assert.equal(
		htuMatches("https://api.example.com/files/a%2fb", "https://api.example.com/files/a%2Fb"),
		true,
		"hex digits are case-insensitive (RFC 3986 section 6.2.2.1)",
	);
	assert.equal(
		htuMatches("https://api.example.com/files/a%2Fb", "https://api.example.com/files/a/b"),
		false,
		"%2F is not / (RFC 3986 section 6.2.2.2)",
	);
});

test("an htu that is not an absolute http(s) URI never matches", () => {
	for (const htu of ["/accounts/42", "ftp://api.example.com/accounts/42", "https://user@api.example.com/accounts/42", "not a uri"]) {
		assert.equal(htuMatches(htu, request), false, `${htu} must not match`);
	}
});
