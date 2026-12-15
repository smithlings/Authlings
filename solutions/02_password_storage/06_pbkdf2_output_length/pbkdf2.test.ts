import assert from "node:assert/strict";
import { test } from "node:test";
import { hashPassword, ITERATIONS, KEY_LENGTH, pbkdf2 } from "./pbkdf2.ts";

export const shipped_failure = "KEY_LENGTH must be 32 bytes";

// RFC 7914 section 11: PBKDF2-HMAC-SHA-256 (P="passwd", S="salt", c=1, dkLen=64).
const rfc7914 =
	"55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";

test("the RFC 7914 section 11 vector", () => {
	assert.equal(pbkdf2("passwd", Buffer.from("salt"), 1, 64).toString("hex"), rfc7914);
});

test("the first block of a longer output is all an attacker needs", () => {
	const first = pbkdf2("passwd", Buffer.from("salt"), 1, 32).toString("hex");
	assert.equal(
		rfc7914.startsWith(first),
		true,
		"T_1 does not depend on T_2: the 64-byte output starts with the 32-byte one (RFC 8018 section 5.2)",
	);
});

test("the output is one SHA-256 block", () => {
	assert.equal(
		KEY_LENGTH,
		32,
		"KEY_LENGTH must be 32 bytes: a second block doubles the defender's work and adds none to the attacker's (RFC 8018 section 5.2)",
	);
	assert.equal(hashPassword("letmein2024", Buffer.from("0123456789abcdef")).length, 32);
});

test("the iteration count meets the OWASP minimum for PBKDF2-HMAC-SHA256", () => {
	assert.ok(ITERATIONS >= 600_000, "OWASP Password Storage Cheat Sheet: 600,000 iterations");
});
