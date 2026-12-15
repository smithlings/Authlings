import assert from "node:assert/strict";
import { test } from "node:test";
import { type AccessRequest, decide, type Policy } from "./policy_errors.ts";

export const shipped_failure = "a forbid that cannot be evaluated must deny";

const staffRead: Policy = { id: "staff-read", effect: "permit", when: () => true };
const legalHold: Policy = {
	id: "legal-hold",
	effect: "forbid",
	// Written as if every principal had clearances. A service account does
	// not, so this throws a TypeError for it.
	when: (r) => r.resource.legalHold && !(r.principal.clearances as readonly string[]).includes("legal"),
};
const reportsOnly: Policy = {
	id: "reports-only",
	effect: "permit",
	when: (r) => (r.principal.clearances as readonly string[]).includes("reports"),
};

const contract = { id: "doc-contract", legalHold: true };
const ada = { id: "u-ada", clearances: ["legal"] };
const lena = { id: "u-lena", clearances: [] };
const exporter = { id: "svc-exporter" };

function request(principal: AccessRequest["principal"]): AccessRequest {
	return { principal, resource: contract };
}

test("legal staff read a document under hold", () => {
	assert.equal(decide([staffRead, legalHold], request(ada)), "allow");
});

test("staff without the legal clearance are refused", () => {
	assert.equal(decide([staffRead, legalHold], request(lena)), "deny", "the forbid is satisfied");
});

test("a permit that throws grants nothing", () => {
	assert.equal(decide([reportsOnly], request(exporter)), "deny", "an erroring permit is not a grant");
});

test("a service account without clearances cannot slip past the hold", () => {
	assert.equal(
		decide([staffRead, legalHold], request(exporter)),
		"deny",
		"a forbid that cannot be evaluated must deny; skipping it turns the guardrail off (Cedar authorization, skip on error)",
	);
});
