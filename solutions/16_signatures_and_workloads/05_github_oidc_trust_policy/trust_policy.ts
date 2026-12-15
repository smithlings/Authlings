// A cloud role that trusts GitHub's issuer trusts every workflow GitHub runs
// unless the policy pins "sub". A wildcard on the repository lets a workflow
// triggered by a pull request, or one in a sibling repository, assume the
// deploy role. The AWS IAM User Guide warns that without a limit on sub,
// "GitHub Actions from organizations or repositories outside of your control
// are able to assume roles". The GitHub OIDC reference gives the sub shape:
//
//	repo:ORG-NAME/REPO-NAME:environment:ENVIRONMENT-NAME
//
// StringEquals compares the whole value. StringLike treats * and ? as wildcards.
//
// TODO:
//  1. Pin the sub of the deploy role to the production environment of the
//     example-org/deploy-service repository, with no wildcard in it.

export interface Claims {
	iss: string;
	aud: string;
	sub: string;
}

export interface Condition {
	operator: "StringEquals" | "StringLike";
	key: "aud" | "sub";
	value: string;
}

export interface TrustPolicy {
	issuer: string;
	conditions: readonly Condition[];
}

export const deployRole: TrustPolicy = {
	issuer: "https://token.actions.githubusercontent.com",
	conditions: [
		{ operator: "StringEquals", key: "aud", value: "sts.amazonaws.com" },
		{ operator: "StringEquals", key: "sub", value: "repo:example-org/deploy-service:environment:production" },
	],
};

function globToRegExp(pattern: string): RegExp {
	const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&");
	return new RegExp(`^${escaped.replaceAll("*", ".*").replaceAll("?", ".")}$`);
}

function holds(condition: Condition, claims: Claims): boolean {
	const actual = claims[condition.key];
	return condition.operator === "StringEquals" ? actual === condition.value : globToRegExp(condition.value).test(actual);
}

// Whether a token that GitHub signed is allowed to assume the role.
export function mayAssume(policy: TrustPolicy, claims: Claims): boolean {
	return claims.iss === policy.issuer && policy.conditions.every((condition) => holds(condition, claims));
}
