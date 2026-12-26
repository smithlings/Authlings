import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createTransfersEndpoint, type Introspection, MAX_AGE_SECONDS, REQUIRED_ACR } from "./step_up.ts";

export const shipped_failure = "recency is measured from auth_time";

const clock = createClock(1_800_000_000_000);
const nowSeconds = clock.now() / 1000;

function setup(info: Partial<Introspection>) {
	const token: Introspection = { active: true, iat: nowSeconds - 10, auth_time: nowSeconds - 60, acr: REQUIRED_ACR, ...info };
	const endpoint = createTransfersEndpoint(async (presented) => (presented === "at-1" ? token : undefined), clock.now);
	return (header?: string) =>
		endpoint(new Request("https://api.example.com/transfers", { method: "POST", headers: header ? { authorization: header } : {} }));
}

test("a token from a sign-in a minute ago is accepted", async () => {
	const response = await setup({})("Bearer at-1");
	assert.equal(response.status, 200);
});

test("a renewed token from last week's sign-in is challenged with max_age; recency is measured from auth_time", async () => {
	const week = 7 * 24 * 3600;
	const response = await setup({ iat: nowSeconds - 5, auth_time: nowSeconds - week })("Bearer at-1");
	assert.equal(
		response.status,
		401,
		"recency is measured from auth_time: a fresh iat only shows when the token was renewed (RFC 9470 section 6.1)",
	);
	const header = response.headers.get("www-authenticate") ?? "";
	assert.match(header, /error="insufficient_user_authentication"/, "RFC 9470 section 3 error code");
	assert.match(
		header,
		new RegExp(`max_age="${MAX_AGE_SECONDS}"`),
		"the challenge tells the client how recent a sign-in is needed (RFC 9470 section 3)",
	);
});

test("a sign-in one second older than max_age is challenged and one at the limit is accepted", async () => {
	assert.equal((await setup({ auth_time: nowSeconds - MAX_AGE_SECONDS })("Bearer at-1")).status, 200);
	assert.equal((await setup({ auth_time: nowSeconds - MAX_AGE_SECONDS - 1 })("Bearer at-1")).status, 401);
});

test("a password-only sign-in is challenged with acr_values", async () => {
	const response = await setup({ acr: "urn:example:acr:pwd" })("Bearer at-1");
	assert.equal(response.status, 401);
	const header = response.headers.get("www-authenticate") ?? "";
	assert.match(header, /error="insufficient_user_authentication"/);
	assert.match(
		header,
		new RegExp(`acr_values="${REQUIRED_ACR}"`),
		"the challenge names the acr that would satisfy the endpoint (RFC 9470 section 3)",
	);
	assert.doesNotMatch(header, /max_age/, "only the unmet requirement is named");
});

test("an unknown or inactive token and a request with no token get plain Bearer challenges", async () => {
	const call = setup({});
	assert.match((await call("Bearer other")).headers.get("www-authenticate") ?? "", /error="invalid_token"/);
	assert.equal((await setup({ active: false })("Bearer at-1")).status, 401);
	const bare = await call();
	assert.equal(bare.status, 401);
	assert.equal(bare.headers.get("www-authenticate"), "Bearer", "no credentials sent, so no error code (RFC 6750 section 3.1)");
});
