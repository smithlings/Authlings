import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { hkdfSha256Vectors } from "#kit/vectors/rfc5869.ts";
import { deriveKeys, hkdfSha256, issueCsrfToken, issueSession, verifySession } from "./hkdf_key_separation.ts";

export const shipped_failure = "must not verify as a session cookie";

const fromHex = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, "hex"));

test("HKDF-SHA-256 matches the RFC 5869 test cases", () => {
	for (const v of hkdfSha256Vectors) {
		const okm = Buffer.from(hkdfSha256(fromHex(v.ikm), fromHex(v.salt), fromHex(v.info), v.length)).toString("hex");
		assert.equal(okm, v.okm, `RFC 5869 test case ${v.case} (section ${v.section})`);
	}
});

test("a CSRF token must not verify as a session cookie", () => {
	const keys = deriveKeys(randomBytes(32));
	const token = issueCsrfToken(keys, "admin");
	assert.equal(
		verifySession(keys, `admin.${token}`),
		undefined,
		"a CSRF token must not verify as a session cookie: each key needs its own info string (RFC 5869 section 3.2)",
	);
});

test("the two keys differ and are 256 bits", () => {
	const keys = deriveKeys(randomBytes(32));
	assert.notDeepEqual(keys.sessionKey, keys.csrfKey, "one master secret must give a different key per purpose (RFC 5869 section 3.2)");
	assert.equal(keys.sessionKey.length, 32, "HMAC-SHA-256 keys are 32 bytes");
	assert.equal(keys.csrfKey.length, 32, "HMAC-SHA-256 keys are 32 bytes");
});

test("derivation is deterministic and a session cookie still verifies", () => {
	const master = randomBytes(32);
	assert.deepEqual(deriveKeys(master), deriveKeys(master), "the same master gives the same keys, so a restart keeps sessions");
	const keys = deriveKeys(master);
	assert.equal(verifySession(keys, issueSession(keys, "alice")), "alice", "an issued session verifies");
	assert.equal(verifySession(deriveKeys(randomBytes(32)), issueSession(keys, "alice")), undefined, "another master's cookie is refused");
});
