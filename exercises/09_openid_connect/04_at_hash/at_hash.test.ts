import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { atHashMatches, halfHash } from "./at_hash.ts";

export const shipped_failure = "left-most half";

// OpenID Connect Core 1.0 Appendix A.3 and A.4, both signed with RS256.
const accessToken = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
const atHash = "77QmUPtjPfzWtF2AnpK9RQ";
const code = "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk";
const cHash = "LDktKdoQak3Pk0cnXxCltA";

test("at_hash is the left-most half of the SHA-256 hash for RS256 (Appendix A.3)", () => {
	assert.equal(
		halfHash(accessToken, "RS256"),
		atHash,
		"at_hash is the base64url of the left-most half of the hash, 128 bits for SHA-256 (OpenID Connect Core 1.0 section 3.1.3.6, Appendix A.3)",
	);
});

test("c_hash is computed the same way over the code (Appendix A.4)", () => {
	assert.equal(
		halfHash(code, "RS256"),
		cHash,
		"c_hash is the left-most half of the hash of the code (OpenID Connect Core 1.0 section 3.3.2.11, Appendix A.4)",
	);
});

test("the hash follows the alg of the ID token, so ES384 keeps 24 bytes of SHA-384", () => {
	const expected = createHash("sha384").update(accessToken, "ascii").digest().subarray(0, 24).toString("base64url");
	assert.equal(
		halfHash(accessToken, "ES384"),
		expected,
		"ES384 hashes with SHA-384 and keeps the left-most 192 bits (OpenID Connect Core 1.0 section 3.1.3.6)",
	);
	assert.equal(halfHash(accessToken, "PS512").length, 43, "SHA-512 keeps 32 bytes, which is 43 base64url characters");
});

test("an unknown alg has no hash", () => {
	assert.throws(() => halfHash(accessToken, "none"), RangeError, "alg none names no hash algorithm");
});

test("the access token that came with the ID token matches its at_hash", () => {
	assert.equal(atHashMatches(atHash, accessToken, "RS256"), true, "the Appendix A.3 pair must match");
});

test("a swapped access token does not match the at_hash", () => {
	assert.equal(
		atHashMatches(atHash, "a-stolen-access-token", "RS256"),
		false,
		"an access token that is not the one the ID token vouches for must be refused (RFC 9700 section 4.6.1)",
	);
});
