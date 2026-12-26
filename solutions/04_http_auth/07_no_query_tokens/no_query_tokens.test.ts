import assert from "node:assert/strict";
import { test } from "node:test";
import { createPhotosApi } from "./no_query_tokens.ts";

export const shipped_failure = "a token in the query string is refused";

const api = createPhotosApi(new Map([["ada-token", "ada"]]));
const albums = "https://photos.example.com/albums";

test("a token in the query string is refused", async () => {
	const response = await api(new Request(`${albums}?access_token=ada-token`));
	assert.equal(response.status, 401, "a token in the query string is refused: it would sit in logs and history (RFC 9700 section 4.3.2)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="photos"',
		"with no header the request lacks credentials, so the challenge carries no error code (RFC 6750 section 3.1)",
	);
});

test("the header token works", async () => {
	const response = await api(new Request(albums, { headers: { Authorization: "Bearer ada-token" } }));
	assert.equal(response.status, 200, "a valid token in the Authorization header is accepted");
	assert.deepEqual(await response.json(), { albums: ["lisbon-2026"], user: "ada" });
});

test("a request without credentials gets a plain challenge", async () => {
	const response = await api(new Request(albums));
	assert.equal(response.status, 401, "no credentials gets 401 (RFC 9110 section 11.4)");
});
