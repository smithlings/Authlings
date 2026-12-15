import assert from "node:assert/strict";
import { test } from "node:test";
import { type Membership, type Project, projectApi, type Store, sessionKey } from "./api.ts";

export const shipped_failure = "an admin of another tenant must not delete";

function store(): Store {
	return {
		sessions: new Map([
			[sessionKey("tok-alice"), "alice"],
			[sessionKey("tok-ada"), "ada"],
			[sessionKey("tok-mallory"), "mallory"],
		]),
		memberships: new Map<string, readonly Membership[]>([
			["alice", [{ tenant: "acme", role: "member" }]],
			["ada", [{ tenant: "acme", role: "admin" }]],
			[
				"mallory",
				[
					{ tenant: "globex", role: "admin" },
					{ tenant: "acme", role: "member" },
				],
			],
		]),
		projects: new Map<string, Project>([
			["p-rocket", { id: "p-rocket", tenant: "acme", name: "Rocket" }],
			["p-gadget", { id: "p-gadget", tenant: "globex", name: "Gadget" }],
		]),
	};
}

function call(s: Store, method: string, url: string, token: string, body?: string): Promise<Response> {
	const init: RequestInit = { method, headers: { authorization: `Bearer ${token}` } };
	if (body !== undefined) {
		init.body = body;
	}
	return projectApi(s)(new Request(url, init));
}

test("a raw token is not stored in the session table", () => {
	const s = store();
	assert.equal(s.sessions.has("tok-alice"), false, "sessions are keyed by SHA-256 of the token");
});

test("an unknown token gets 401", async () => {
	assert.equal((await call(store(), "GET", "https://acme.example.com/api/projects/p-rocket", "tok-guess")).status, 401);
});

test("a member reads a project of their tenant", async () => {
	assert.equal((await call(store(), "GET", "https://acme.example.com/api/projects/p-rocket", "tok-alice")).status, 200);
});

test("a project of another tenant is not found under this tenant", async () => {
	const response = await call(store(), "GET", "https://acme.example.com/api/projects/p-gadget", "tok-alice");
	assert.equal(response.status, 404, "the project must belong to the tenant in the URL (OWASP API1:2023)");
});

test("a non-member cannot use another tenant's host", async () => {
	const response = await call(store(), "GET", "https://globex.example.com/api/projects/p-gadget", "tok-alice");
	assert.equal(response.status, 404, "alice is not a member of globex");
});

test("a PATCH cannot move a project to another tenant", async () => {
	const s = store();
	const url = "https://acme.example.com/api/projects/p-rocket";
	await call(s, "PATCH", url, "tok-alice", '{"name":"Rocket 2","tenant":"globex"}');
	assert.equal(s.projects.get("p-rocket")?.name, "Rocket 2");
	assert.equal(s.projects.get("p-rocket")?.tenant, "acme", "tenant is not writable (OWASP API3:2023)");
});

test("a member cannot delete", async () => {
	const response = await call(store(), "DELETE", "https://acme.example.com/api/projects/p-rocket", "tok-alice");
	assert.equal(response.status, 403, "delete requires admin (OWASP API5:2023)");
});

test("an admin of another tenant cannot delete here", async () => {
	const s = store();
	const response = await call(s, "DELETE", "https://acme.example.com/api/projects/p-rocket", "tok-mallory");
	assert.equal(response.status, 403, "an admin of another tenant must not delete: mallory is admin of globex and only a member of acme");
	assert.ok(s.projects.has("p-rocket"));
});

test("an admin of this tenant deletes", async () => {
	const s = store();
	assert.equal((await call(s, "DELETE", "https://acme.example.com/api/projects/p-rocket", "tok-ada")).status, 204);
	assert.equal(s.projects.has("p-rocket"), false);
});
