// Cedar evaluates permit and forbid policies with default deny and "forbid
// overrides permit", so a tenant boundary belongs in one forbid that no
// permit written later can cross. Without it, every permit must remember
// the tenant check, and the first one that forgets is a cross-tenant read
// (OWASP API1:2023). Cedar docs, Authorization: "forbid policies effectively
// define permission 'guardrails' that permit policies cannot cross." Cedar
// skips a policy that errors, so a guardrail that errors grants; the wrapper
// below already denies when diagnostics carry errors.
//
//	forbid (principal, action, resource) when { resource.archived };
//
// TODO:
//  1. Add a forbid to POLICIES that applies unless the principal's tenant
//     equals the resource's tenant.

import { type EntityJson, isAuthorized } from "@cedar-policy/cedar-wasm/nodejs";

export const POLICIES = `
permit (principal in Role::"member", action == Action::"read", resource);
permit (principal, action == Action::"update", resource)
when { resource.owner == principal };
permit (principal in Role::"admin", action in [Action::"read", Action::"update", Action::"delete"], resource);
forbid (principal, action, resource) when { principal.suspended };
forbid (principal, action, resource) unless { principal.tenant == resource.tenant };
`;

export interface User {
	readonly id: string;
	readonly tenant: string;
	readonly role: "member" | "admin";
	readonly suspended: boolean;
}

export interface Doc {
	readonly id: string;
	readonly tenant?: string;
	readonly owner: string;
}

export interface Store {
	readonly users: ReadonlyMap<string, User>;
	readonly docs: ReadonlyMap<string, Doc>;
}

// Entities come from the store, never from the request: the caller sends
// only ids, so it cannot claim a tenant or a role.
function entities(store: Store, userId: string, docId: string): EntityJson[] {
	const out: EntityJson[] = [];
	const user = store.users.get(userId);
	if (user !== undefined) {
		out.push({
			uid: { type: "User", id: user.id },
			attrs: { tenant: user.tenant, suspended: user.suspended },
			parents: [{ type: "Role", id: user.role }, ...(user.role === "admin" ? [{ type: "Role", id: "member" }] : [])],
		});
	}
	const doc = store.docs.get(docId);
	if (doc !== undefined) {
		const attrs: EntityJson["attrs"] = { owner: { __entity: { type: "User", id: doc.owner } } };
		if (doc.tenant !== undefined) {
			attrs.tenant = doc.tenant;
		}
		out.push({ uid: { type: "Doc", id: doc.id }, attrs, parents: [] });
	}
	return out;
}

export function authorize(store: Store, userId: string, action: string, docId: string): boolean {
	const answer = isAuthorized({
		principal: { type: "User", id: userId },
		action: { type: "Action", id: action },
		resource: { type: "Doc", id: docId },
		context: {},
		policies: { staticPolicies: POLICIES },
		entities: entities(store, userId, docId),
	});
	if (answer.type !== "success" || answer.response.diagnostics.errors.length > 0) {
		return false;
	}
	return answer.response.decision === "allow";
}
