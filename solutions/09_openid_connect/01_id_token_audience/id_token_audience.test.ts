import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { acceptsIdToken, type IdTokenClaims } from "./id_token_audience.ts";

export const shipped_failure = "issued to another client";

const expected = { issuer: "https://id.example.com", clientId: "shop-web" };
const clock = createClock(Date.UTC(2026, 11, 1));

function claimsFor(aud: string | string[]): IdTokenClaims {
	const iat = Math.floor(clock.now() / 1000);
	return { iss: "https://id.example.com", sub: "u-4821", aud, exp: iat + 300, iat };
}

test("an ID token issued to this client is accepted", () => {
	assert.equal(acceptsIdToken(claimsFor("shop-web"), expected, clock.now), true, "a token for this client_id must be accepted");
});

test("an ID token issued to another client is refused", () => {
	assert.equal(
		acceptsIdToken(claimsFor("blog-web"), expected, clock.now),
		false,
		"the token was issued to another client, so it must be refused (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
	assert.equal(
		acceptsIdToken(claimsFor(["blog-web", "analytics-web"]), expected, clock.now),
		false,
		"an array that does not list this client is issued to another client too (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});

test("an array that lists this client is accepted", () => {
	assert.equal(
		acceptsIdToken(claimsFor(["shop-web"]), expected, clock.now),
		true,
		"aud may be an array, and this client is in it (OpenID Connect Core 1.0 section 2)",
	);
});

test("an expired ID token is refused", () => {
	const claims = claimsFor("shop-web");
	const later = createClock(clock.now() + 301_000);
	assert.equal(
		acceptsIdToken(claims, expected, later.now),
		false,
		"the current time must be before exp (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});
