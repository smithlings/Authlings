// A policy condition can fail to evaluate: an attribute is missing, a value
// has the wrong type. Cedar skips such a policy ("skip on error"), which is
// safe for a permit but turns a forbid that errors into no forbid at all. A
// service account created without `clearances` then reads documents under
// legal hold. Cedar's docs leave the choice to the caller: "applications can
// always choose to look at the authorization response's diagnostics and
// take a different decision if an evaluated policy produces errors."
//
//	try { hit = policy.when(request); } catch (error) { errors.push(policy.id); }
//
// TODO:
//  1. When a policy throws, record it; a forbid that cannot be evaluated
//     must deny. An erroring permit still grants nothing.

export interface Principal {
	readonly id: string;
	readonly clearances?: readonly string[];
}

export interface Document {
	readonly id: string;
	readonly legalHold: boolean;
}

export interface AccessRequest {
	readonly principal: Principal;
	readonly resource: Document;
}

export interface Policy {
	readonly id: string;
	readonly effect: "permit" | "forbid";
	readonly when: (request: AccessRequest) => boolean;
}

export type Decision = "allow" | "deny";

export function decide(policies: readonly Policy[], request: AccessRequest): Decision {
	let permitted = false;
	for (const policy of policies) {
		let satisfied: boolean;
		try {
			satisfied = policy.when(request);
		} catch {
			if (policy.effect === "forbid") {
				return "deny";
			}
			continue;
		}
		if (satisfied && policy.effect === "forbid") {
			return "deny";
		}
		permitted ||= satisfied;
	}
	return permitted ? "allow" : "deny";
}
