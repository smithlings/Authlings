import assert from "node:assert/strict";
import { test } from "node:test";
import { check, type Tuple } from "./zanzibar.ts";

export const shipped_failure = "a viewer of the parent folder must not edit";

// Zanzibar section 2.1, Table 1, with names in place of numeric user ids.
const tuples = new Set<Tuple>([
	"doc:roadmap#owner@alice",
	"doc:roadmap#editor@group:eng#member",
	"group:eng#member@bob",
	"doc:roadmap#viewer@carol",
	"doc:roadmap#parent@folder:plans#...",
	"folder:plans#viewer@dave",
]);

test("an owner edits and views", () => {
	assert.equal(check(tuples, "doc:roadmap", "editor", "alice"), true, "owner is inside editor");
	assert.equal(check(tuples, "doc:roadmap", "viewer", "alice"), true, "editor is inside viewer");
});

test("a member of an editor group edits", () => {
	assert.equal(check(tuples, "doc:roadmap", "editor", "bob"), true, "the userset group:eng#member is an editor");
});

test("a direct viewer views but does not edit", () => {
	assert.equal(check(tuples, "doc:roadmap", "viewer", "carol"), true);
	assert.equal(check(tuples, "doc:roadmap", "editor", "carol"), false);
});

test("a viewer of the parent folder views the document", () => {
	assert.equal(check(tuples, "doc:roadmap", "viewer", "dave"), true, "parent folder viewers are viewers");
});

test("a viewer of the parent folder cannot edit the document", () => {
	assert.equal(
		check(tuples, "doc:roadmap", "editor", "dave"),
		false,
		"a viewer of the parent folder must not edit: the parent rewrite belongs to viewer (Zanzibar section 2.3.1, Figure 1)",
	);
});

test("someone with no tuple gets nothing", () => {
	assert.equal(check(tuples, "doc:roadmap", "viewer", "mallory"), false);
	assert.equal(check(tuples, "doc:roadmap", "owner", "bob"), false);
});
