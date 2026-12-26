import assert from "node:assert/strict";
import { test } from "node:test";
import { checkHtu } from "./origin.ts";

export const shipped_failure = "htu must be compared with the configured origin";

const ORIGIN = "https://api.example.com";
// What photos.example.org received from the client, made for itself.
const photosProof = { htm: "GET", htu: "https://photos.example.org/accounts/42" };

test("a proof made for another host is refused even when X-Forwarded-Host names that host", () => {
	const replayed = new Request(`${ORIGIN}/accounts/42`, { headers: { "x-forwarded-host": "photos.example.org" } });
	assert.throws(
		() => checkHtu(photosProof, replayed, ORIGIN),
		"htu must be compared with the configured origin, never one rebuilt from X-Forwarded-Host (RFC 9449 section 4.3 check 9)",
	);
});

test("a proof made for another host is refused when the request URL was built from its Host header", () => {
	// A Node framework sets request.url from the Host the sender chose.
	const replayed = new Request("https://photos.example.org/accounts/42", { headers: { "x-forwarded-proto": "https" } });
	assert.throws(
		() => checkHtu(photosProof, replayed, ORIGIN),
		"the host in request.url came from the Host header, so it must not be trusted",
	);
});

test("a proof for this origin and path is accepted, query ignored", () => {
	const request = new Request(`${ORIGIN}/accounts/42?page=2`, { headers: { "x-forwarded-host": "api.example.com" } });
	assert.doesNotThrow(
		() => checkHtu({ htu: `${ORIGIN}/accounts/42` }, request, ORIGIN),
		"a proof for the configured origin must be accepted",
	);
});

test("a proof for this origin but another path is refused", () => {
	const request = new Request(`${ORIGIN}/accounts/42`);
	assert.throws(() => checkHtu({ htu: `${ORIGIN}/accounts/42/transfers` }, request, ORIGIN), "the path is part of htu");
});
