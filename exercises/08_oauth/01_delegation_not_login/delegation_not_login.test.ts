import assert from "node:assert/strict";
import { test } from "node:test";
import { type Introspection, loginWithAccessToken } from "./delegation_not_login.ts";

export const shipped_failure = "a token issued to another client must not sign anyone in";

const tokens = new Map<string, Introspection>([
	["at-shop", { active: true, sub: "user-4711", client_id: "shop-mobile" }],
	["at-quiz", { active: true, sub: "user-4711", client_id: "quiz-app" }],
	["at-expired", { active: false }],
]);

async function introspect(token: string): Promise<Introspection> {
	return tokens.get(token) ?? { active: false };
}

test("a token issued to this client signs its user in", async () => {
	assert.equal(await loginWithAccessToken("at-shop", introspect), "user-4711");
});

test("a token the user granted to another app is not a login", async () => {
	assert.equal(
		await loginWithAccessToken("at-quiz", introspect),
		undefined,
		"a token issued to another client must not sign anyone in: quiz-app could replay it here as the user (RFC 6749 section 10.16)",
	);
});

test("an inactive or unknown token signs nobody in", async () => {
	assert.equal(await loginWithAccessToken("at-expired", introspect), undefined);
	assert.equal(await loginWithAccessToken("at-guessed", introspect), undefined);
});
