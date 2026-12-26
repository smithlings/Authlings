import assert from "node:assert/strict";
import { test } from "node:test";
import { mayPatch, type PatchOperation } from "./scim_patch_attributes.ts";

export const shipped_failure = "a path-less replace must not set roles";

const admin = [{ value: "admin" }];

test("regression check: a self-service attribute is allowed, by path and in any case", () => {
	assert.equal(mayPatch([{ op: "replace", path: "displayName", value: "Alice" }]), true);
	assert.equal(
		mayPatch([{ op: "replace", path: "NAME.givenName", value: "Alice" }]),
		true,
		"attribute names are case insensitive (RFC 7643 section 2.1)",
	);
});

test("regression check: roles named in a path are refused, in any case", () => {
	assert.equal(mayPatch([{ op: "replace", path: "roles", value: admin }]), false);
	assert.equal(mayPatch([{ op: "replace", path: "Roles", value: admin }]), false, "Roles is the attribute roles (RFC 7643 section 2.1)");
	assert.equal(
		mayPatch([{ op: "remove", path: 'roles[value eq "auditor"]' }]),
		false,
		"a filter path still names roles (RFC 7644 section 3.5.2.2)",
	);
});

test("a path-less replace must not set roles", () => {
	const operation: PatchOperation = { op: "replace", value: { roles: admin } };
	assert.equal(
		mayPatch([operation]),
		false,
		"a path-less replace must not set roles: the value carries the attributes (RFC 7644 section 3.5.2.3)",
	);
});

test("a path-less add must not set roles next to an allowed attribute", () => {
	const operation: PatchOperation = { op: "add", value: { displayName: "Alice", Roles: admin } };
	assert.equal(mayPatch([operation]), false, "one forbidden attribute in the value refuses the operation (RFC 7644 section 3.5.2.1)");
});

test("a path-less replace of allowed attributes is allowed", () => {
	assert.equal(mayPatch([{ op: "replace", value: { displayName: "Alice", nickName: "al" } }]), true);
});

test("a path-less operation whose value is not an object is refused", () => {
	assert.equal(
		mayPatch([{ op: "replace", value: "admin" }]),
		false,
		"a path-less value must be a list of attributes (RFC 7644 section 3.5.2.3)",
	);
});
