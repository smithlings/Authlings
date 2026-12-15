// JSON.parse keeps the last of two members with the same name. Another
// parser in the same system may keep the first. When the check and the code
// that acts on it read different members, the attacker writes both. Apache
// CouchDB (CVE-2017-12635) validated new users in JavaScript, which saw the
// last "roles", and stored them through an Erlang parser, which used the
// first: {"roles": ["_admin"], "roles": []} passed and made an administrator.
//
// RFC 8259 section 4: "When the names within an object are not unique, the
// behavior of software that receives such an object is unpredictable."
// memberNames(text) in members.ts lists every member name with the number of
// the object it is in, escapes decoded.
//
//	import { memberNames } from "./members.ts";
//	const seen = new Set<string>();
//
// TODO:
//  1. Refuse a signup where any object, at any depth, repeats a member name.
import { memberNames } from "./members.ts";

export interface Signup {
	readonly name: string;
	readonly password: string;
}

function refuseDuplicateMembers(text: string): void {
	const seen = new Set<string>();
	for (const { object, name } of memberNames(text)) {
		const key = `${object}:${name}`;
		if (seen.has(key)) throw new Error(`the member name "${name}" appears twice in one object`);
		seen.add(key);
	}
}

// Users cannot give themselves roles. An administrator grants them later.
export function parseSignup(text: string): Signup {
	const doc: unknown = JSON.parse(text);
	refuseDuplicateMembers(text);
	if (typeof doc !== "object" || doc === null || Array.isArray(doc)) throw new Error("a signup must be a JSON object");
	const { name, password, roles } = doc as Record<string, unknown>;
	if (typeof name !== "string" || typeof password !== "string") throw new Error("a signup needs a name and a password");
	if (roles !== undefined && (!Array.isArray(roles) || roles.length > 0)) throw new Error("a signup cannot assign roles");
	return { name, password };
}
