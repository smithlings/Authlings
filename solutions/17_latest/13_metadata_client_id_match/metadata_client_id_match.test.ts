import assert from "node:assert/strict";
import { test } from "node:test";
import { createRegistry, type FetchDocument } from "./metadata_client_id_match.ts";

export const shipped_failure = "the document's client_id must equal the URL it was fetched from";

const cimd = "draft-ietf-oauth-client-id-metadata-document-03";
const victim = "https://app.example.com/client";
const attacker = "https://attacker.example.org/client";

const documents: Record<string, Record<string, unknown>> = {
	[victim]: { client_id: victim, redirect_uris: ["https://app.example.com/cb"], token_endpoint_auth_method: "none" },
	// Hosted by the attacker, claiming the victim's identity and asking for the attacker's redirect.
	[attacker]: { client_id: victim, redirect_uris: ["https://attacker.example.org/cb"], token_endpoint_auth_method: "none" },
	"https://slash.example.com/client": { client_id: "https://slash.example.com/client/", redirect_uris: ["https://slash.example.com/cb"] },
	"https://port.example.com/client": { client_id: "https://port.example.com:443/client", redirect_uris: ["https://port.example.com/cb"] },
	"https://secret.example.com/client": {
		client_id: "https://secret.example.com/client",
		redirect_uris: ["https://secret.example.com/cb"],
		token_endpoint_auth_method: "client_secret_basic",
	},
	"https://private.example.com/client": {
		client_id: "https://private.example.com/client",
		redirect_uris: ["https://private.example.com/cb"],
		client_secret: "s3cr3t-in-a-public-document",
	},
};

const fetchDocument: FetchDocument = async (url) => documents[url];

test("a document that names its own URL is registered", async () => {
	const registry = createRegistry(fetchDocument);
	const client = await registry.register(victim);
	assert.equal(client?.clientId, victim, "a document from the real owner must register under its URL");
	assert.ok(registry.redirectUriAllowed(victim, "https://app.example.com/cb"), "its redirect_uri must be allowed");
});

test("a document that claims another client_id is refused and the victim's entry is untouched", async () => {
	const registry = createRegistry(fetchDocument);
	await registry.register(victim);
	assert.equal(
		await registry.register(attacker),
		undefined,
		`the document's client_id must equal the URL it was fetched from (${cimd} section 4)`,
	);
	assert.ok(registry.redirectUriAllowed(victim, "https://app.example.com/cb"), "the victim's redirect_uri must still be allowed");
	assert.ok(
		!registry.redirectUriAllowed(victim, "https://attacker.example.org/cb"),
		`the attacker's redirect_uri must not be added to the victim (${cimd} section 4)`,
	);
});

test("the match is by string, so a trailing slash or a default port is a different client_id", async () => {
	const registry = createRegistry(fetchDocument);
	for (const url of ["https://slash.example.com/client", "https://port.example.com/client"]) {
		assert.equal(
			await registry.register(url),
			undefined,
			`${url} must match its client_id character for character, with no normalization (${cimd} section 4)`,
		);
	}
});

test("a document that uses a shared secret is refused", async () => {
	const registry = createRegistry(fetchDocument);
	for (const url of ["https://secret.example.com/client", "https://private.example.com/client"]) {
		assert.equal(await registry.register(url), undefined, `a public document cannot hold a shared secret (${cimd} section 4.1)`);
	}
});

test("a redirect_uri is allowed only as an exact string", async () => {
	const registry = createRegistry(fetchDocument);
	await registry.register(victim);
	for (const uri of [
		"https://app.example.com/cb/",
		"https://app.example.com/cb/evil",
		"https://app.example.com/CB",
		"https://app.example.com/cb?x=1",
	]) {
		assert.ok(!registry.redirectUriAllowed(victim, uri), `${uri} is not the registered redirect_uri (${cimd} section 4.2)`);
	}
});

test("a client that was never registered has no redirect_uris", () => {
	const registry = createRegistry(fetchDocument);
	assert.ok(!registry.redirectUriAllowed(victim, "https://app.example.com/cb"), "an unknown client_id allows nothing");
});
