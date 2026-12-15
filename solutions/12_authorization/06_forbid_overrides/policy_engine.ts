// A policy set with permits and forbids needs one rule for combining them,
// and it must not depend on the order the policies were written in. With
// "first match wins", a broad permit placed above a forbid quietly cancels
// it, so a member reads a document under legal hold. Cedar's rule, from its
// authorization docs: "If any forbid policy evaluates to true, then the
// final result is Deny. Else, if any permit policy evaluates to true, then
// the final result is Allow. Otherwise (i.e., no policy is satisfied), the
// final result is Deny."
//
//	const hits = policies.filter((p) => p.when(request));
//	const anyAudit = hits.some((p) => p.effect === "audit");
//
// TODO:
//  1. Return "deny" when any satisfied policy is a forbid, "allow" when any
//     satisfied policy is a permit, and "deny" otherwise.

export interface Principal {
	readonly id: string;
	readonly tenant: string;
	readonly roles: readonly string[];
}

export interface Document {
	readonly id: string;
	readonly tenant: string;
	readonly legalHold: boolean;
}

export interface AccessRequest {
	readonly principal: Principal;
	readonly action: "read" | "delete";
	readonly resource: Document;
}

export interface Policy {
	readonly id: string;
	readonly effect: "permit" | "forbid";
	readonly when: (request: AccessRequest) => boolean;
}

export type Decision = "allow" | "deny";

export function decide(policies: readonly Policy[], request: AccessRequest): Decision {
	const satisfied = policies.filter((policy) => policy.when(request));
	if (satisfied.some((policy) => policy.effect === "forbid")) {
		return "deny";
	}
	return satisfied.some((policy) => policy.effect === "permit") ? "allow" : "deny";
}
