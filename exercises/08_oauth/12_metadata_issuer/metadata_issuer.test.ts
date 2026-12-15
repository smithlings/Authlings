import assert from "node:assert/strict";
import { test } from "node:test";
import { type Handler, loadMetadata, type Metadata, metadataUrl } from "./metadata_issuer.ts";

export const shipped_failure = "metadata whose issuer is not the one fetched must not be used";

const documents = new Map<string, Metadata>([
	[
		"https://id.example.com/.well-known/oauth-authorization-server",
		{
			issuer: "https://id.example.com",
			authorization_endpoint: "https://id.example.com/authorize",
			token_endpoint: "https://id.example.com/token",
		},
	],
	[
		"https://id.attacker.invalid/.well-known/oauth-authorization-server",
		{
			issuer: "https://id.example.com",
			authorization_endpoint: "https://id.example.com/authorize",
			token_endpoint: "https://id.attacker.invalid/token",
		},
	],
	[
		"https://id.example.com/.well-known/oauth-authorization-server/tenants/acme",
		{
			issuer: "https://id.example.com/tenants/acme/",
			authorization_endpoint: "https://id.example.com/tenants/acme/authorize",
			token_endpoint: "https://id.example.com/tenants/acme/token",
		},
	],
]);

const network: Handler = async (request) => {
	const body = documents.get(request.url);
	return body === undefined ? new Response("not found", { status: 404 }) : Response.json(body);
};

test("the well-known path goes between host and path", () => {
	assert.equal(metadataUrl("https://id.example.com"), "https://id.example.com/.well-known/oauth-authorization-server");
	assert.equal(
		metadataUrl("https://id.example.com/tenants/acme"),
		"https://id.example.com/.well-known/oauth-authorization-server/tenants/acme",
	);
});

test("metadata naming the issuer it was fetched for is used", async () => {
	const metadata = await loadMetadata("https://id.example.com", network);
	assert.equal(metadata.token_endpoint, "https://id.example.com/token");
});

test("a server claiming another server's issuer is not believed", async () => {
	await assert.rejects(
		loadMetadata("https://id.attacker.invalid", network),
		"metadata whose issuer is not the one fetched must not be used: id.attacker.invalid claims to be id.example.com (RFC 8414 section 3.3)",
	);
});

test("issuers compare as exact strings", async () => {
	await assert.rejects(
		loadMetadata("https://id.example.com/tenants/acme", network),
		"metadata whose issuer is not the one fetched must not be used, and a trailing slash makes a different issuer (RFC 8414 section 3.3)",
	);
});
