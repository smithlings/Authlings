import assert from "node:assert/strict";
import { test } from "node:test";
import { type Account, createReportsApi } from "./unauthorized_or_forbidden.ts";

export const shipped_failure = "a request without credentials gets 401";

const tokens = new Map<string, Account>([
	["finance-token-ada", { user: "ada", roles: ["finance"] }],
	["support-token-grace", { user: "grace", roles: ["support"] }],
]);
const api = createReportsApi(tokens);
const url = "https://api.example.com/reports/q3";

function withToken(token: string): Request {
	return new Request(url, { headers: { Authorization: `Bearer ${token}` } });
}

test("a request without credentials gets 401 and a challenge", async () => {
	const response = await api(new Request(url));
	assert.equal(response.status, 401, "a request without credentials gets 401 (RFC 9110 section 11.4)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="reports"',
		"a 401 must carry a WWW-Authenticate challenge (RFC 9110 section 11.6.1)",
	);
});

test("an unknown token gets 401 and a challenge", async () => {
	const response = await api(withToken("revoked-token"));
	assert.equal(response.status, 401, "credentials that fail get 401 with a new challenge (RFC 9110 section 11.4)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="reports"',
		"a 401 must carry a challenge (RFC 9110 section 11.6.1)",
	);
});

test("a known user without the finance role gets 403", async () => {
	const response = await api(withToken("support-token-grace"));
	assert.equal(response.status, 403, "valid credentials that are not enough get 403 (RFC 9110 section 11.4)");
});

test("a finance user gets the report", async () => {
	const response = await api(withToken("finance-token-ada"));
	assert.equal(response.status, 200, "a finance user is allowed");
	assert.deepEqual(await response.json(), { report: "q3-revenue", viewer: "ada" });
});
