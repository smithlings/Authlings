import assert from "node:assert/strict";
import { test } from "node:test";
import { type AccessRequest, type Document, decide, type Policy } from "./policy_engine.ts";

export const shipped_failure = "a satisfied forbid must win";

const memberRead: Policy = {
	id: "members-read-own-tenant",
	effect: "permit",
	when: (r) => r.action === "read" && r.principal.tenant === r.resource.tenant,
};
const legalHold: Policy = {
	id: "legal-hold",
	effect: "forbid",
	when: (r) => r.resource.legalHold && !r.principal.roles.includes("legal"),
};
const policies = [memberRead, legalHold];

const mallory = { id: "u-mallory", tenant: "acme", roles: ["member"] };
const plan: Document = { id: "doc-plan", tenant: "acme", legalHold: false };
const contract: Document = { id: "doc-contract", tenant: "acme", legalHold: true };

function read(resource: Document): AccessRequest {
	return { principal: mallory, action: "read", resource };
}

test("with no policies every request is denied", () => {
	assert.equal(decide([], read(plan)), "deny", "default deny: nothing permits it");
});

test("a member reads a document of their tenant", () => {
	assert.equal(decide(policies, read(plan)), "allow");
});

test("a member cannot delete without a permit", () => {
	assert.equal(decide(policies, { ...read(plan), action: "delete" }), "deny", "default deny");
});

test("a legal hold denies even though a permit matches", () => {
	assert.equal(
		decide(policies, read(contract)),
		"deny",
		"a satisfied forbid must win over any permit, whatever the order (Cedar authorization algorithm)",
	);
});

test("the order of the policies does not change the answer", () => {
	assert.equal(decide([legalHold, memberRead], read(contract)), "deny");
	assert.equal(decide([legalHold, memberRead], read(plan)), "allow");
});
