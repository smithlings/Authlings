import assert from "node:assert/strict";
import { test } from "node:test";
import { createNotesApi } from "./duplicate_authorization.ts";

export const shipped_failure = "two Authorization headers get 400 and no token is chosen";

const users = new Map([
	["ada-token", "ada"],
	["mallory-token", "mallory"],
]);
const api = createNotesApi(users);
const url = "https://notes.example.com/notes";

function twoLines(first: string, second: string): Request {
	const headers = new Headers();
	headers.append("Authorization", `Bearer ${first}`);
	headers.append("Authorization", `Bearer ${second}`);
	return new Request(url, { headers });
}

test("two Authorization headers get 400 invalid_request", async () => {
	for (const request of [twoLines("mallory-token", "ada-token"), twoLines("ada-token", "mallory-token")]) {
		const response = await api(request);
		assert.equal(
			response.status,
			400,
			"two Authorization headers get 400 and no token is chosen (RFC 9110 section 5.3, RFC 6750 section 3.1)",
		);
		assert.match(
			response.headers.get("WWW-Authenticate") ?? "",
			/error="invalid_request"/,
			"a malformed request is invalid_request (RFC 6750 section 3.1)",
		);
	}
});

test("one header line holding two credentials gets 400", async () => {
	const request = new Request(url, { headers: { Authorization: "Bearer mallory-token, Bearer ada-token" } });
	const response = await api(request);
	assert.equal(response.status, 400, "a comma is not a b64token character, so the joined value does not parse (RFC 6750 section 2.1)");
});

test("one valid token gets the notes", async () => {
	const response = await api(new Request(url, { headers: { Authorization: "Bearer ada-token" } }));
	assert.equal(response.status, 200, "a single valid credential is accepted");
	assert.deepEqual(await response.json(), { notes: ["standup at 9"], user: "ada" });
});

test("a request without Authorization gets a plain challenge", async () => {
	const response = await api(new Request(url));
	assert.equal(response.status, 401, "no credentials gets 401 (RFC 9110 section 11.4)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="notes"',
		"no error code when no credentials were sent (RFC 6750 section 3.1)",
	);
});

test("an unknown token gets invalid_token", async () => {
	const response = await api(new Request(url, { headers: { Authorization: "Bearer stale-token" } }));
	assert.equal(response.status, 401, "a token the server does not know gets 401 (RFC 6750 section 3.1)");
	assert.match(
		response.headers.get("WWW-Authenticate") ?? "",
		/error="invalid_token"/,
		"invalid_token names the failure (RFC 6750 section 3.1)",
	);
});
