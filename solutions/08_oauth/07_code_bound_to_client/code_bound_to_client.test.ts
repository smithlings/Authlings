import assert from "node:assert/strict";
import { test } from "node:test";
import { type IssuedCode, redeem } from "./code_bound_to_client.ts";

export const shipped_failure = "a code issued to another client must be refused";

function codes(): Map<string, IssuedCode> {
	return new Map([
		[
			"SplxlOBeZQQYbYS6WxSbIA",
			{ clientId: "shop-web", redirectUri: "https://shop.example.com/callback", sub: "user-4711", redeemed: false },
		],
	]);
}

test("the client the code was issued to redeems it", () => {
	const result = redeem(codes(), "SplxlOBeZQQYbYS6WxSbIA", "shop-web", "https://shop.example.com/callback");
	assert.ok("access_token" in result);
	assert.equal(result.sub, "user-4711");
});

test("another client cannot redeem an intercepted code", () => {
	assert.deepEqual(
		redeem(codes(), "SplxlOBeZQQYbYS6WxSbIA", "quiz-app", "https://shop.example.com/callback"),
		{ error: "invalid_grant" },
		"a code issued to another client must be refused (RFC 6749 section 4.1.3)",
	);
});

test("the redirect_uri must be identical to the one in the authorization request", () => {
	assert.deepEqual(
		redeem(codes(), "SplxlOBeZQQYbYS6WxSbIA", "shop-web", "https://attacker.invalid/callback"),
		{ error: "invalid_grant" },
		"a code redeemed with another redirect_uri must be refused (RFC 6749 section 4.1.3)",
	);
});
