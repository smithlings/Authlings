import assert from "node:assert/strict";
import { test } from "node:test";
import { apiHandler, type Caller } from "./routes.ts";

export const shipped_failure = "a member must not delete a user";

const sessions = new Map<string, Caller>([
	["tok-member", { id: "u-mallory", roles: ["member"] }],
	["tok-admin", { id: "u-ada", roles: ["member", "admin"] }],
]);
const handler = apiHandler(sessions);

function call(method: string, path: string, token: string): Promise<Response> {
	return handler(new Request(`https://api.example.com${path}`, { method, headers: { authorization: `Bearer ${token}` } }));
}

test("a member reads a user profile", async () => {
	assert.equal((await call("GET", "/api/users/u-bob", "tok-member")).status, 200);
});

test("a member cannot open the admin reports", async () => {
	assert.equal((await call("GET", "/api/admin/reports", "tok-member")).status, 403, "reports require admin");
});

test("a member cannot delete a user by switching GET to DELETE", async () => {
	const response = await call("DELETE", "/api/users/u-bob", "tok-member");
	assert.equal(
		response.status,
		403,
		"a member must not delete a user: the route requires admin even though its path is not under /api/admin/ (OWASP API5:2023)",
	);
});

test("an admin deletes a user", async () => {
	assert.equal((await call("DELETE", "/api/users/u-bob", "tok-admin")).status, 204);
});

test("a route nobody declared is not found", async () => {
	assert.equal((await call("POST", "/api/users/u-bob", "tok-admin")).status, 404, "default deny: no route, no access");
});
