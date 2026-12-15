import assert from "node:assert/strict";
import { test } from "node:test";
import { createOrdersApi, type Grant } from "./bearer_error_codes.ts";

export const shipped_failure = "no error code when no credentials were sent";

const grants = new Map<string, Grant>([
	["buyer-token", { user: "ada", scopes: ["orders:read"] }],
	["viewer-token", { user: "grace", scopes: ["profile"] }],
]);
const api = createOrdersApi(grants);
const url = "https://shop.example.com/orders";

function send(authorization: string | null): Promise<Response> {
	return api(new Request(url, authorization === null ? {} : { headers: { Authorization: authorization } }));
}

test("a request without credentials gets 401 and no error code", async () => {
	const response = await send(null);
	assert.equal(response.status, 401, "no credentials gets 401 (RFC 9110 section 11.4)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="orders"',
		"no error code when no credentials were sent: the client was told nothing is wrong yet (RFC 6750 section 3.1)",
	);
});

test("a malformed Authorization value gets 400 invalid_request", async () => {
	const response = await send("Bearer a b");
	assert.equal(response.status, 400, "a malformed request gets 400 (RFC 6750 section 3.1)");
	assert.equal(response.headers.get("WWW-Authenticate"), 'Bearer realm="orders", error="invalid_request"', "the code is invalid_request");
});

test("an unknown token gets 401 invalid_token", async () => {
	const response = await send("Bearer revoked-token");
	assert.equal(response.status, 401, "a token that fails gets 401 (RFC 6750 section 3.1)");
	assert.equal(response.headers.get("WWW-Authenticate"), 'Bearer realm="orders", error="invalid_token"', "the code is invalid_token");
});

test("a token without the scope gets 403 insufficient_scope and the scope needed", async () => {
	const response = await send("Bearer viewer-token");
	assert.equal(response.status, 403, "too little privilege gets 403 (RFC 6750 section 3.1)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Bearer realm="orders", error="insufficient_scope", scope="orders:read"',
		"insufficient_scope names the scope that would work",
	);
});

test("a token with the scope gets the orders", async () => {
	const response = await send("Bearer buyer-token");
	assert.equal(response.status, 200, "a token with the scope is accepted");
	assert.deepEqual(await response.json(), { orders: ["PO-1042"], user: "ada" });
});
