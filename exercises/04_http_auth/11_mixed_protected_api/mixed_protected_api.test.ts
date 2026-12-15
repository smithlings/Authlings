import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { createProjectsApi, type Grant } from "./mixed_protected_api.ts";

export const shipped_failure = "two Authorization headers get 400";

function sha256Hex(token: string): string {
	return crypto.createHash("sha256").update(token).digest("hex");
}

const api = createProjectsApi(
	new Map<string, Grant>([
		[sha256Hex("maintainer-token"), { user: "ada", scopes: ["projects:read", "projects:write"] }],
		[sha256Hex("reader-token"), { user: "grace", scopes: ["projects:read"] }],
		[sha256Hex("profile-token"), { user: "linus", scopes: ["profile"] }],
	]),
);
const url = "https://api.example.com/projects";

function withHeader(token: string): Request {
	return new Request(url, { headers: { Authorization: `Bearer ${token}` } });
}

test("two Authorization headers get 400", async () => {
	const headers = new Headers();
	headers.append("Authorization", "Bearer reader-token");
	headers.append("Authorization", "Bearer maintainer-token");
	const response = await api(new Request(url, { headers }));
	assert.equal(
		response.status,
		400,
		"two Authorization headers get 400 and no token is chosen (RFC 9110 section 5.3, RFC 6750 section 3.1)",
	);
	assert.match(
		response.headers.get("WWW-Authenticate") ?? "",
		/error="invalid_request"/,
		"the code is invalid_request (RFC 6750 section 3.1)",
	);
});

test("a token in the query string is refused", async () => {
	const response = await api(new Request(`${url}?access_token=maintainer-token`));
	assert.equal(response.status, 401, "a token in the query string is not read (RFC 9700 section 4.3.2)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="projects"',
		"no credentials were sent, so no error code (RFC 6750 section 3.1)",
	);
});

test("a token without the scope gets 403 insufficient_scope", async () => {
	const response = await api(withHeader("profile-token"));
	assert.equal(response.status, 403, "a known token with too little scope gets 403 (RFC 6750 section 3.1)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="projects", error="insufficient_scope", scope="projects:read"',
		"insufficient_scope names the scope that would work",
	);
});

test("an unknown token gets 401 invalid_token", async () => {
	const response = await api(withHeader("revoked-token"));
	assert.equal(response.status, 401, "a token that fails gets 401 (RFC 6750 section 3.1)");
	assert.equal(response.headers.get("WWW-Authenticate"), 'Bearer realm="projects", error="invalid_token"', "the code is invalid_token");
});

test("a request without credentials gets a bare challenge", async () => {
	const response = await api(new Request(url));
	assert.equal(response.status, 401, "no credentials gets 401 (RFC 9110 section 11.4)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="projects"',
		"no error code when no credentials were sent (RFC 6750 section 3.1)",
	);
});

test("a malformed value gets 400", async () => {
	const response = await api(new Request(url, { headers: { Authorization: "Bearer a b" } }));
	assert.equal(response.status, 400, "text after the token is malformed (RFC 6750 section 2.1)");
});

test("a reader gets the projects", async () => {
	const response = await api(withHeader("reader-token"));
	assert.equal(response.status, 200, "a token with the scope is accepted");
	assert.deepEqual(await response.json(), { projects: ["apollo"], user: "grace" });
});
