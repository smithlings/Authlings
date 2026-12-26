import assert from "node:assert/strict";
import { test } from "node:test";
import { go } from "./no_open_redirector.ts";

export const shipped_failure = "must not redirect off the shop: an open redirector";

function at(query: string): Request {
	return new Request(`https://shop.example.com/go?${query}`);
}

test("a path on the shop is followed, with the other parameters passed on", async () => {
	const response = await go(at("to=%2Fcart&utm_source=mail"));
	assert.equal(response.status, 302);
	assert.equal(response.headers.get("location"), "https://shop.example.com/cart?utm_source=mail");
});

test("a code sent to /go by a loose redirect_uri match never leaves the shop", async () => {
	// The authorization server matched redirect_uri against https://shop.example.com/*
	// and appended the victim's code to it.
	const code = "SplxlOBeZQQYbYS6WxSbIA";
	for (const to of [
		"https://attacker.invalid/",
		"//attacker.invalid/",
		"/\\attacker.invalid/",
		"https://shop.example.com.attacker.invalid/",
	]) {
		const response = await go(at(`to=${encodeURIComponent(to)}&code=${code}`));
		const location = response.headers.get("location") ?? "";
		assert.ok(
			location === "" || new URL(location).origin === "https://shop.example.com",
			`to=${to} must not redirect off the shop: an open redirector hands the code to ${location} (RFC 9700 section 4.11.1)`,
		);
		assert.equal(response.status, 400, `to=${to} must be answered with 400`);
	}
});
