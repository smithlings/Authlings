// I AM NOT DONE

// Mass assignment: an update handler that copies the request body onto the
// record lets the client write properties it was never meant to touch, such
// as its own `role`, or `active` after an admin suspended it. OWASP files
// this under API3:2023, Broken Object Property Level Authorization: "Allow
// changes only to the object's properties that should be updated by the
// client."
//
//	const allowed = ["nickname"] as const;
//	for (const key of allowed) if (typeof body[key] === "string") next[key] = body[key];
//
// TODO:
//  1. Copy only displayName and timezone, and only when they are strings.

export interface User {
	readonly id: string;
	readonly displayName: string;
	readonly timezone: string;
	readonly role: "member" | "admin";
	readonly active: boolean;
}

export function updateProfile(user: User, body: Record<string, unknown>): User {
	return { ...user, ...body } as User;
}
