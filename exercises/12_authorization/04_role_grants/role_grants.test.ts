import assert from "node:assert/strict";
import { test } from "node:test";
import { type Account, assignRole, permissionsOf } from "./role_grants.ts";

export const shipped_failure = "a support lead cannot grant admin";

function people(): { lead: Account; agent: Account; hire: Account; admin: Account } {
	return {
		lead: { id: "u-lena", roles: ["support_lead"] },
		agent: { id: "u-mallory", roles: ["agent"] },
		hire: { id: "u-noah", roles: [] },
		admin: { id: "u-ada", roles: ["admin"] },
	};
}

test("a support lead makes a new hire an agent", () => {
	const { lead, hire } = people();
	assert.equal(assignRole(lead, hire, "agent"), true, "the lead holds every permission of agent");
	assert.ok(permissionsOf(hire.roles).has("tickets:reply"));
});

test("an agent cannot assign roles at all", () => {
	const { agent, hire } = people();
	assert.equal(assignRole(agent, hire, "agent"), false, "assigning needs roles:assign");
	assert.deepEqual(hire.roles, []);
});

test("a support lead cannot make themselves admin", () => {
	const { lead } = people();
	assert.equal(
		assignRole(lead, lead, "admin"),
		false,
		"a support lead cannot grant admin: it carries users:delete and billing:refund, which the lead does not hold (NIST SP 800-162 section 2)",
	);
	assert.ok(!permissionsOf(lead.roles).has("users:delete"), "the lead's permissions are unchanged");
});

test("a support lead cannot make someone else admin", () => {
	const { lead, agent } = people();
	assert.equal(assignRole(lead, agent, "admin"), false, "the grant would still exceed the lead's own permissions");
});

test("an admin makes a support lead", () => {
	const { admin, agent } = people();
	assert.equal(assignRole(admin, agent, "support_lead"), true);
	assert.ok(permissionsOf(agent.roles).has("roles:assign"));
});
