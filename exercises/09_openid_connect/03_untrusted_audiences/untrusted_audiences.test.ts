import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptsAudience } from "./untrusted_audiences.ts";

export const shipped_failure = "not trusted";

const expected = { clientId: "shop-web", trustedAudiences: new Set(["shop-web", "shop-api"]) };

test("a token issued to this client alone is accepted", () => {
	assert.equal(acceptsAudience({ aud: "shop-web" }, expected), true, "this client is the only audience");
});

test("a token issued to this client and a trusted service is accepted", () => {
	assert.equal(
		acceptsAudience({ aud: ["shop-web", "shop-api"] }, expected),
		true,
		"every audience is trusted, so the token is for this client (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});

test("a token that lists an audience this client does not trust is refused", () => {
	assert.equal(
		acceptsAudience({ aud: ["shop-web", "analytics-web"] }, expected),
		false,
		"analytics-web is not trusted by this client, so the token must be rejected (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});

test("an azp naming this client does not make an untrusted audience trusted", () => {
	assert.equal(
		acceptsAudience({ aud: ["shop-web", "analytics-web"], azp: "shop-web" }, expected),
		false,
		"azp is an extension claim, and an extra audience that is not trusted is refused whatever azp says (OpenID Connect Core 1.0 section 2)",
	);
});

test("a token that does not list this client is refused", () => {
	assert.equal(
		acceptsAudience({ aud: "shop-api" }, expected),
		false,
		"a trusted audience is not this client, and the token must list the client (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});
