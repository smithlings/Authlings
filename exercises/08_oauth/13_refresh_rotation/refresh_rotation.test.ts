import assert from "node:assert/strict";
import { test } from "node:test";
import { rotate, type Store } from "./refresh_rotation.ts";

export const shipped_failure = "revoke the family";

function freshStore(): Store {
	return {
		tokens: new Map([
			["rt1-alice", { family: "alice-phone", used: false }],
			["rt1-bob", { family: "bob-laptop", used: false }],
		]),
		revokedFamilies: new Set(),
	};
}

function next(result: ReturnType<typeof rotate>): string {
	assert.ok("refresh_token" in result, "the rotation should have answered with a new refresh token");
	return result.refresh_token;
}

test("a refresh token is swapped for a new one and works once", () => {
	const store = freshStore();
	const rt2 = next(rotate(store, "rt1-alice"));
	assert.notEqual(rt2, "rt1-alice");
	next(rotate(store, rt2));
	assert.deepEqual(rotate(store, "rt1-alice"), { error: "invalid_grant" }, "the old token must not work again (RFC 9700 section 4.14.2)");
});

test("reuse of a rotated token revokes the family", () => {
	const store = freshStore();
	// The thief refreshes first with the stolen rt1 and holds rt2. Then the real client shows up with rt1.
	const thiefsRt2 = next(rotate(store, "rt1-alice"));
	assert.deepEqual(rotate(store, "rt1-alice"), { error: "invalid_grant" });
	assert.deepEqual(
		rotate(store, thiefsRt2),
		{ error: "invalid_grant" },
		"a reused refresh token must revoke the family, so the thief's newest token stops working (RFC 9700 section 4.14.2)",
	);
});

test("a revoked family does not touch another user's tokens", () => {
	const store = freshStore();
	rotate(store, "rt1-alice");
	rotate(store, "rt1-alice");
	next(rotate(store, "rt1-bob"));
});
