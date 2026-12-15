import assert from "node:assert/strict";
import { test } from "node:test";
import { createIntrospection } from "./introspection_auth.ts";

export const shipped_failure = "token scanning: an unauthenticated";

const endpoint = createIntrospection({
	credentials: new Map([["calendar-api", "s3cret-of-the-calendar-api"]]),
	tokens: new Map([["at-4711", { sub: "user-4711", scope: "orders:read" }]]),
});

function ask(token: string, authorization?: string): Promise<Response> {
	const headers = new Headers({ "content-type": "application/x-www-form-urlencoded" });
	if (authorization !== undefined) headers.set("authorization", authorization);
	return endpoint(new Request("https://id.example.com/introspect", { method: "POST", headers, body: new URLSearchParams({ token }) }));
}

const basic = (id: string, secret: string): string => `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`;

test("a resource server with its secret learns that a token is active", async () => {
	const response = await ask("at-4711", basic("calendar-api", "s3cret-of-the-calendar-api"));
	assert.equal(response.status, 200);
	assert.deepEqual(await response.json(), { active: true, sub: "user-4711", scope: "orders:read" });
});

test("a caller with no credentials is refused", async () => {
	const response = await ask("at-4711");
	assert.equal(response.status, 401, "token scanning: an unauthenticated caller must get 401, not an answer (RFC 7662 section 2.1)");
	assert.match(response.headers.get("www-authenticate") ?? "", /^Basic/i);
});

test("a caller with the wrong secret is refused", async () => {
	assert.equal((await ask("at-4711", basic("calendar-api", "guess"))).status, 401);
	assert.equal((await ask("at-4711", basic("mail-api", "s3cret-of-the-calendar-api"))).status, 401);
	assert.equal((await ask("at-4711", "Bearer at-4711")).status, 401);
});

test("an unknown token answers active false to an authenticated caller", async () => {
	const response = await ask("guess", basic("calendar-api", "s3cret-of-the-calendar-api"));
	assert.deepEqual(await response.json(), { active: false });
});
