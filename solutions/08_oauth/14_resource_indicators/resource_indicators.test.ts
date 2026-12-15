import assert from "node:assert/strict";
import { test } from "node:test";
import { type AccessTokenClaims, type Client, issueAccessToken } from "./resource_indicators.ts";

export const shipped_failure = "audience: a token for the calendar API";

const calendar = "https://api.example.com/calendar";
const mail = "https://api.example.com/mail";
const client: Client = { id: "shop-web", allowedResources: [calendar, mail] };

/** What an API does with a token: it takes it only when it is named in aud. */
function accepts(api: string, claims: AccessTokenClaims): boolean {
	return claims.aud.includes(api);
}

function claimsFor(resources: string[]): AccessTokenClaims {
	const result = issueAccessToken(client, resources);
	assert.ok("aud" in result, "the request should have been granted");
	return result;
}

test("a token for the calendar API is accepted by the calendar API", () => {
	assert.ok(accepts(calendar, claimsFor([calendar])));
});

test("the calendar API cannot replay its token at the mail API", () => {
	assert.equal(
		accepts(mail, claimsFor([calendar])),
		false,
		"audience: a token for the calendar API must not be accepted by the mail API (RFC 8707 section 3)",
	);
});

test("a token asked for both resources names both", () => {
	const claims = claimsFor([calendar, mail]);
	assert.ok(accepts(calendar, claims) && accepts(mail, claims));
});

test("an unknown resource, a resource with a fragment and no resource are invalid_target", () => {
	for (const resources of [["https://api.example.com/billing"], [`${calendar}#frag`], ["not a uri"], []]) {
		assert.deepEqual(
			issueAccessToken(client, resources),
			{ error: "invalid_target" },
			`resource ${JSON.stringify(resources)} must be refused (RFC 8707 section 2)`,
		);
	}
});
