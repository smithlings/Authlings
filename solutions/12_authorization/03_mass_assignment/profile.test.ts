import assert from "node:assert/strict";
import { test } from "node:test";
import { type User, updateProfile } from "./profile.ts";

export const shipped_failure = "role is not a property the client may write";

const mallory: User = { id: "u-mallory", displayName: "Mallory", timezone: "UTC", role: "member", active: false };

function patch(body: string): User {
	return updateProfile(mallory, JSON.parse(body) as Record<string, unknown>);
}

test("a user changes their display name and timezone", () => {
	const next = patch('{"displayName":"M.","timezone":"Europe/Oslo"}');
	assert.equal(next.displayName, "M.");
	assert.equal(next.timezone, "Europe/Oslo");
});

test("a user cannot make themselves admin", () => {
	const next = patch('{"displayName":"M.","role":"admin"}');
	assert.equal(next.role, "member", "role is not a property the client may write (OWASP API3:2023)");
});

test("a suspended user cannot reactivate themselves", () => {
	const next = patch('{"active":true}');
	assert.equal(next.active, false, "active is set by an admin, never by the account itself (OWASP API3:2023)");
});

test("a user cannot change their id", () => {
	assert.equal(patch('{"id":"u-ada"}').id, "u-mallory", "the id is not writable");
});

test("a display name that is not a string is ignored", () => {
	assert.equal(patch('{"displayName":{"toString":"x"}}').displayName, "Mallory", "only strings are written");
});
