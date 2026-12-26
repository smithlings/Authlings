import assert from "node:assert/strict";
import { test } from "node:test";
import { type Claims, deployRole, mayAssume } from "./trust_policy.ts";

export const shipped_failure = "a pull_request workflow must not assume the deploy role";

// Subject shapes from the GitHub OIDC reference, "Example subject claims".
function tokenFor(sub: string): Claims {
	return { iss: "https://token.actions.githubusercontent.com", aud: "sts.amazonaws.com", sub };
}

test("a pull_request workflow in the repository cannot assume the deploy role", () => {
	assert.equal(
		mayAssume(deployRole, tokenFor("repo:example-org/deploy-service:pull_request")),
		false,
		"a pull_request workflow must not assume the deploy role: anyone who can open a pull request would deploy",
	);
});

test("a branch workflow in the repository cannot assume the deploy role", () => {
	assert.equal(
		mayAssume(deployRole, tokenFor("repo:example-org/deploy-service:ref:refs/heads/experiment")),
		false,
		"only the production environment may assume the role, so a branch of the repository is refused (GitHub OIDC reference, environment subject)",
	);
});

test("a workflow in another repository of the organization cannot assume the deploy role", () => {
	assert.equal(
		mayAssume(deployRole, tokenFor("repo:example-org/internal-wiki:environment:production")),
		false,
		"a sibling repository is outside the one the role was made for (AWS IAM User Guide, GitHub OIDC trust)",
	);
});

test("a repository with a longer name that starts the same cannot assume the deploy role", () => {
	assert.equal(
		mayAssume(deployRole, tokenFor("repo:example-org/deploy-service-fork:environment:production")),
		false,
		"the sub is compared as a whole, so a longer name that begins with the repository's is refused",
	);
});

test("a trust policy has no wildcard in its sub condition", () => {
	for (const condition of deployRole.conditions.filter((entry) => entry.key === "sub")) {
		assert.doesNotMatch(
			condition.value,
			/[*?]/,
			"the sub condition must name one repository and environment, with no * or ? (AWS IAM User Guide)",
		);
	}
});

test("regression check: the production environment of the repository assumes the deploy role", () => {
	assert.equal(
		mayAssume(deployRole, tokenFor("repo:example-org/deploy-service:environment:production")),
		true,
		"the workflow the role exists for must still work",
	);
});

test("regression check: a token from another issuer or audience is refused", () => {
	const sub = "repo:example-org/deploy-service:environment:production";
	assert.equal(mayAssume(deployRole, { ...tokenFor(sub), iss: "https://attacker.invalid" }), false, "the issuer must match");
	assert.equal(mayAssume(deployRole, { ...tokenFor(sub), aud: "sts.example.org" }), false, "the audience must match");
});
