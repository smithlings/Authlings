// A SCIM PATCH operation may name its attribute in "path", or leave "path"
// out and carry the attributes in "value". A check that reads only "path"
// lets a user set their own roles with a path-less replace. RFC 7644 section
// 3.5.2.3: "If the "path" parameter is omitted, the target is assumed to be
// the resource itself. In this case, the "value" attribute SHALL contain a
// list of one or more attributes that are to be replaced." Section 3.5.2.1
// says the same for add. Attribute names are case insensitive (RFC 7643
// section 2.1), which attributeOf already handles. A path-less operation:
//
//	{ "op": "replace", "value": { "displayName": "Al", "roles": [{ "value": "admin" }] } }
//
// TODO:
//  1. Make mayPatch check every attribute a path-less operation sets, the
//     keys of its value, against the same allowlist as a path.
export interface PatchOperation {
	op: "add" | "replace" | "remove";
	path?: string;
	value?: unknown;
}

// What a user may change on their own account.
const selfService = new Set(["displayname", "nickname", "title", "name", "phonenumbers", "preferredlanguage"]);

/** The attributes an operation sets: its path, or for a path-less one the keys of its value (RFC 7644 section 3.5.2.3). */
function touched(operation: PatchOperation): string[] {
	if (operation.path !== undefined) return [attributeOf(operation.path)];
	const value = operation.value;
	if (typeof value !== "object" || value === null || Array.isArray(value)) return [""];
	return Object.keys(value).map(attributeOf);
}

/** The top-level attribute a path names, lower-cased: "name.givenName" is "name". */
export function attributeOf(path: string): string {
	return (path.split(/[.[]/)[0] ?? "").toLowerCase();
}

export function mayPatch(operations: readonly PatchOperation[]): boolean {
	return operations.every((operation) => touched(operation).every((attribute) => selfService.has(attribute)));
}
