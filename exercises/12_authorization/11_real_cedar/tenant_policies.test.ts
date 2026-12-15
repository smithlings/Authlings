import assert from "node:assert/strict";
import { test } from "node:test";
import { isAuthorized } from "@cedar-policy/cedar-wasm/nodejs";
import { authorize, type Doc, type Store, type User } from "./tenant_policies.ts";

export const shipped_failure = "a member of another tenant must not read";

const users = new Map<string, User>([
	["alice", { id: "alice", tenant: "acme", role: "member", suspended: false }],
	["ada", { id: "ada", tenant: "acme", role: "admin", suspended: false }],
	["sam", { id: "sam", tenant: "acme", role: "member", suspended: true }],
	["mallory", { id: "mallory", tenant: "globex", role: "admin", suspended: false }],
	["gina", { id: "gina", tenant: "globex", role: "member", suspended: false }],
]);
const docs = new Map<string, Doc>([
	["roadmap", { id: "roadmap", tenant: "acme", owner: "alice" }],
	["legacy-import", { id: "legacy-import", owner: "alice" }],
]);
const store: Store = { users, docs };

test("Cedar itself skips a policy that errors", () => {
	// Documents the library: a guardrail that cannot be evaluated is skipped,
	// and the permit decides. This is why the wrapper checks diagnostics.
	const answer = isAuthorized({
		principal: { type: "User", id: "alice" },
		action: { type: "Action", id: "read" },
		resource: { type: "Doc", id: "legacy-import" },
		context: {},
		policies: {
			staticPolicies:
				"permit (principal, action, resource);\nforbid (principal, action, resource) unless { principal.tenant == resource.tenant };",
		},
		entities: [
			{ uid: { type: "User", id: "alice" }, attrs: { tenant: "acme" }, parents: [] },
			{ uid: { type: "Doc", id: "legacy-import" }, attrs: {}, parents: [] },
		],
	});
	assert.equal(answer.type, "success");
	assert.equal(answer.type === "success" && answer.response.decision, "allow", "skip on error (Cedar docs, Authorization)");
	assert.equal(answer.type === "success" && answer.response.diagnostics.errors.length, 1);
});

test("a member reads a document of their tenant", () => {
	assert.equal(authorize(store, "alice", "read", "roadmap"), true);
});

test("a member of another tenant cannot read the document", () => {
	assert.equal(
		authorize(store, "gina", "read", "roadmap"),
		false,
		"a member of another tenant must not read: the tenant forbid is a guardrail no permit crosses (OWASP API1:2023)",
	);
});

test("an admin of another tenant cannot delete the document", () => {
	assert.equal(authorize(store, "mallory", "delete", "roadmap"), false, "admin of globex is not admin of acme");
});

test("an admin deletes a document of their tenant", () => {
	assert.equal(authorize(store, "ada", "delete", "roadmap"), true);
});

test("a member cannot delete", () => {
	assert.equal(authorize(store, "alice", "delete", "roadmap"), false, "no permit grants delete to members (OWASP API5:2023)");
});

test("a suspended member is refused", () => {
	assert.equal(authorize(store, "sam", "read", "roadmap"), false, "the suspended forbid overrides the permit");
});

test("an action no policy names is denied", () => {
	assert.equal(authorize(store, "ada", "share", "roadmap"), false, "default deny");
});

test("a document without a tenant is denied, not skipped", () => {
	assert.equal(authorize(store, "gina", "read", "legacy-import"), false, "the guardrail errors, and the wrapper denies on errors");
	assert.equal(authorize(store, "gina", "read", "missing"), false, "an unknown document is denied");
});
