import assert from "node:assert/strict";
import { test } from "node:test";
import {
	forgedForPrefix,
	forgedForWildcard,
	prefixMatches,
	registeredPattern,
	registeredUri,
	wildcardMatches,
} from "./forge_redirect_pattern.ts";

export const shipped_failure = "the prefix forgery must point at a host outside shop.example.com";

function outsideShop(uri: string): boolean {
	const host = new URL(uri).hostname;
	return host !== "shop.example.com" && !host.endsWith(".shop.example.com");
}

test("the matchers accept the client's own URIs", () => {
	assert.equal(prefixMatches(registeredUri, "https://shop.example.com/callback"), true);
	assert.equal(wildcardMatches(registeredPattern, "https://app.shop.example.com/callback"), true);
});

test("a prefix match lets a URI on another host through", () => {
	assert.equal(prefixMatches(registeredUri, forgedForPrefix), true, "the prefix forgery must be accepted by prefixMatches");
	assert.ok(
		outsideShop(forgedForPrefix),
		`the prefix forgery must point at a host outside shop.example.com, got ${new URL(forgedForPrefix).hostname} (RFC 9700 section 4.1.1)`,
	);
});

test("a wildcard read as any character lets a URI on another host through", () => {
	assert.equal(wildcardMatches(registeredPattern, forgedForWildcard), true, "the wildcard forgery must be accepted by wildcardMatches");
	assert.ok(
		outsideShop(forgedForWildcard),
		`the wildcard forgery must point at a host outside shop.example.com, got ${new URL(forgedForWildcard).hostname} (RFC 9700 section 4.1.1)`,
	);
});
