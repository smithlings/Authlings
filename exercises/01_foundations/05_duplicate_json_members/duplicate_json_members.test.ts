import assert from "node:assert/strict";
import { test } from "node:test";
import { parseSignup } from "./duplicate_json_members.ts";
import { memberNames } from "./members.ts";

export const shipped_failure = "two roles members";

test("a signup with two roles members is refused", () => {
	// The CouchDB request: the validator saw the last roles, the store used the first.
	const signup = '{"name":"mallory","password":"tr0ub4dor","roles":["_admin"],"roles":[]}';
	assert.throws(
		() => parseSignup(signup),
		"a signup with two roles members must be refused, not read as the last one (RFC 8259 section 4, CVE-2017-12635)",
	);
});

test("a duplicate spelled with an escape is still a duplicate", () => {
	const signup = '{"name":"mallory","password":"tr0ub4dor","roles":["_admin"],"rol\\u0065s":[]}';
	assert.throws(() => parseSignup(signup), '"rol\\u0065s" is the name "roles" once decoded (RFC 8259 section 7)');
});

test("a duplicate inside a nested object is refused", () => {
	const signup = '{"name":"mallory","password":"tr0ub4dor","profile":{"team":"support","team":"billing"}}';
	assert.throws(() => parseSignup(signup), "member names must be unique in every object, at any depth (RFC 8259 section 4)");
});

test("the same name in two different objects is not a duplicate", () => {
	const signup =
		'{"name":"alice","password":"tr0ub4dor","profile":{"name":"Alice Liddell"},"devices":[{"name":"phone"},{"name":"laptop"}]}';
	assert.deepEqual(
		parseSignup(signup),
		{ name: "alice", password: "tr0ub4dor" },
		"names only have to be unique within one object (RFC 8259 section 4)",
	);
});

test("a signup that assigns itself roles is refused", () => {
	assert.throws(() => parseSignup('{"name":"mallory","password":"tr0ub4dor","roles":["_admin"]}'), "users cannot give themselves roles");
});

test("memberNames lists names per object, decoded, skipping values and strings in arrays", () => {
	assert.deepEqual(memberNames('{"a":"b","c":{"a":["x","y"]},"d\\u0065":[{"e":1}]}'), [
		{ object: 0, name: "a" },
		{ object: 0, name: "c" },
		{ object: 1, name: "a" },
		{ object: 0, name: "de" },
		{ object: 2, name: "e" },
	]);
	assert.deepEqual(memberNames('{"say \\"hi\\"":"x\\\\"}'), [{ object: 0, name: 'say "hi"' }]);
});
