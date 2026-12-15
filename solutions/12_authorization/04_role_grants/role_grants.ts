// In role-based access control, permissions belong to roles and users get
// roles. So handing out a role is itself an access decision: a user who may
// assign roles and can assign any role can make themselves admin. NIST SP
// 800-162 section 2, on RBAC: "access is implicitly predetermined by the
// person assigning the roles to each individual". Grant only what you hold:
// every permission in the role being assigned must already be the actor's.
//
//	const mine = permissionsOf(actor.roles);
//	const subset = [...wanted].every((p) => mine.has(p));
//
// TODO:
//  1. Refuse the grant unless every permission of `role` is in the actor's
//     own permissions.

export type Permission = "tickets:read" | "tickets:reply" | "roles:assign" | "users:delete" | "billing:refund";
export type RoleName = "agent" | "support_lead" | "admin";

export const rolePermissions: Readonly<Record<RoleName, readonly Permission[]>> = {
	agent: ["tickets:read", "tickets:reply"],
	support_lead: ["tickets:read", "tickets:reply", "roles:assign"],
	admin: ["tickets:read", "tickets:reply", "roles:assign", "users:delete", "billing:refund"],
};

export interface Account {
	readonly id: string;
	readonly roles: RoleName[];
}

export function permissionsOf(roles: readonly RoleName[]): Set<Permission> {
	return new Set(roles.flatMap((role) => rolePermissions[role]));
}

export function assignRole(actor: Account, target: Account, role: RoleName): boolean {
	const mine = permissionsOf(actor.roles);
	if (!mine.has("roles:assign")) {
		return false;
	}
	if (!rolePermissions[role].every((permission) => mine.has(permission))) {
		return false;
	}
	if (!target.roles.includes(role)) {
		target.roles.push(role);
	}
	return true;
}
