import assert from "node:assert/strict";
import { test } from "node:test";
import { type Client, isRegisteredRedirectUri } from "./exact_redirect_uri.ts";

export const shipped_failure = "must be refused: redirect URIs compare as exact strings";

const shop: Client = { client_id: "shop-web", redirect_uris: ["https://shop.example.com/callback"] };

test("the registered redirect URI is accepted", () => {
	assert.equal(isRegisteredRedirectUri(shop, "https://shop.example.com/callback"), true);
});

test("anything that is not the same string is refused", () => {
	for (const requested of [
		"https://shop.example.com/callback/attacker",
		"https://shop.example.com/callbackx",
		"https://shop.example.com/callback/",
		"https://shop.example.com/callback?next=https://attacker.invalid/",
		"https://SHOP.example.com/callback",
		"https://shop.example.com/x/../callback",
		"https://shop.example.com:443/callback",
		"https://shop.example.com.attacker.invalid/callback",
		"https://attacker.invalid/.shop.example.com/",
		"not a url",
	]) {
		assert.equal(
			isRegisteredRedirectUri(shop, requested),
			false,
			`${requested} must be refused: redirect URIs compare as exact strings (RFC 9700 section 4.1.3)`,
		);
	}
});
