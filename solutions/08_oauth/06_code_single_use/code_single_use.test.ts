import assert from "node:assert/strict";
import { test } from "node:test";
import { redeem, type Store } from "./code_single_use.ts";

export const shipped_failure = "a code used more than once must be refused";

function freshStore(): Store {
	return {
		codes: new Map([["SplxlOBeZQQYbYS6WxSbIA", { clientId: "shop-web", sub: "user-4711", redeemed: false, accessTokens: [] }]]),
		activeTokens: new Set(),
	};
}

test("a code buys one access token", () => {
	const store = freshStore();
	const result = redeem(store, "SplxlOBeZQQYbYS6WxSbIA", "shop-web");
	assert.ok("access_token" in result, "the first redemption must return an access token");
	assert.ok(store.activeTokens.has(result.access_token));
});

test("a code is refused the second time it is redeemed", () => {
	const store = freshStore();
	redeem(store, "SplxlOBeZQQYbYS6WxSbIA", "shop-web");
	assert.deepEqual(
		redeem(store, "SplxlOBeZQQYbYS6WxSbIA", "shop-web"),
		{ error: "invalid_grant" },
		"a code used more than once must be refused with invalid_grant (RFC 6749 section 4.1.2)",
	);
});

test("a second redemption revokes the tokens the first one bought", () => {
	const store = freshStore();
	const first = redeem(store, "SplxlOBeZQQYbYS6WxSbIA", "shop-web");
	assert.ok("access_token" in first);
	redeem(store, "SplxlOBeZQQYbYS6WxSbIA", "shop-web");
	assert.equal(
		store.activeTokens.has(first.access_token),
		false,
		"the token bought with a code that was then replayed should be revoked (RFC 6749 section 4.1.2)",
	);
});
