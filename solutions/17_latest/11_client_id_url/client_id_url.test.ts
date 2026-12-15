import assert from "node:assert/strict";
import { test } from "node:test";
import { clientIdUrl } from "./client_id_url.ts";

export const shipped_failure = "a client_id with a dot segment must be refused";

const issuer = "https://as.example.com/tenant";
const cimd = "draft-ietf-oauth-client-id-metadata-document-03";

test("a client_id with dot segments is refused, before the parser removes them", () => {
	for (const raw of [
		"https://app.example.com/clients/../admin",
		"https://app.example.com/./client",
		"https://app.example.com/a/%2e%2e/b",
		"https://app.example.com/a/%2E/b",
	]) {
		assert.equal(clientIdUrl(raw, issuer), undefined, `a client_id with a dot segment must be refused: ${raw} (${cimd} section 3)`);
	}
});

test("a client_id is kept as sent", () => {
	assert.equal(
		clientIdUrl("https://app.example.com/client", issuer),
		"https://app.example.com/client",
		"a plain https URL with a path is valid",
	);
	assert.equal(
		clientIdUrl("https://app.example.com:443/client", issuer),
		"https://app.example.com:443/client",
		`":443" makes a different identifier, so it must be kept (${cimd} section 3)`,
	);
	assert.equal(
		clientIdUrl("https://app.example.com/client?v=2", issuer),
		"https://app.example.com/client?v=2",
		"a query is discouraged but allowed",
	);
});

test("other malformed client_id URLs are refused", () => {
	for (const raw of [
		"http://app.example.com/client",
		"https://alice@app.example.com/client",
		"https://app.example.com/",
		"https://app.example.com",
		"https://app.example.com/client#main",
		"https://app.example.com/client#",
		"app.example.com/client",
	]) {
		assert.equal(clientIdUrl(raw, issuer), undefined, `${raw} is not a Client Identifier URL (${cimd} section 3)`);
	}
});

test("a client_id equal to the server's own issuer is refused", () => {
	assert.equal(clientIdUrl(issuer, issuer), undefined, `a client must not share the issuer identifier (${cimd} section 10.1)`);
});
