import assert from "node:assert/strict";
import { test } from "node:test";
import { accessClaims, start } from "../fixtures/tokens.ts";
import { isAccepted, type RevocationStore } from "./revocation_jti.ts";

export const shipped_failure = "a revocation store that fails must fail closed";

const revoked = new Set(["jti-revoked"]);
const working: RevocationStore = { isRevoked: async (jti) => revoked.has(jti) };

test("a store that cannot answer fails closed", async () => {
	const down: RevocationStore = {
		isRevoked: async () => {
			throw new Error("connect ECONNREFUSED redis.example.com:6379");
		},
	};
	assert.equal(
		await isAccepted(accessClaims(start, { jti: "jti-1" }), down),
		false,
		"a revocation store that fails must fail closed: no answer is not 'not revoked' (RFC 7519 section 4.1.7)",
	);
});

test("a revoked token is refused and a live one accepted", async () => {
	assert.equal(await isAccepted(accessClaims(start, { jti: "jti-revoked" }), working), false, "a revoked jti must be refused");
	assert.equal(await isAccepted(accessClaims(start, { jti: "jti-1" }), working), true, "a jti that is not revoked is accepted");
});

test("a token without a usable jti is refused", async () => {
	for (const jti of [undefined, "", 7, null]) {
		assert.equal(
			await isAccepted({ ...accessClaims(start), jti }, working),
			false,
			`jti ${JSON.stringify(jti)} cannot be checked against the store, so the token cannot be revoked and is refused`,
		);
	}
});
