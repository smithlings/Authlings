import assert from "node:assert/strict";
import { test } from "node:test";
import { forFips, forNewStore, traits } from "./algorithms.ts";

export const shipped_failure = "bcrypt is not memory-hard";

test("fast hashes have no cost to raise", () => {
	assert.deepEqual(traits.md5, { tunableCost: false, memory: "not memory-hard" }, "MD5 runs at full speed, every time");
	assert.deepEqual(traits.sha256, { tunableCost: false, memory: "not memory-hard" }, "SHA-256 is built to be fast");
});

test("PBKDF2 and bcrypt raise time, not memory", () => {
	assert.deepEqual(
		traits["pbkdf2-sha256"],
		{ tunableCost: true, memory: "not memory-hard" },
		"PBKDF2 has an iteration count and needs only an HMAC state (RFC 8018 section 5.2)",
	);
	assert.deepEqual(
		traits.bcrypt,
		{ tunableCost: true, memory: "not memory-hard" },
		"bcrypt is not memory-hard: its cost is a work factor and its whole state is about 4 KiB of Blowfish tables (OWASP Password Storage Cheat Sheet)",
	);
});

test("scrypt and the Argon2 variants walk memory in different orders", () => {
	assert.equal(traits.scrypt.memory, "data-dependent", "scrypt reads V[j] with j = Integerify (X) mod N (RFC 7914 section 5)");
	assert.equal(traits.argon2d.memory, "data-dependent", "Argon2d uses data-dependent memory access (RFC 9106 section 1)");
	assert.equal(traits.argon2i.memory, "data-independent", "Argon2i uses data-independent memory access (RFC 9106 section 1)");
	assert.equal(
		traits.argon2id.memory,
		"independent, then dependent",
		"Argon2id works as Argon2i for the first half of the first pass, then as Argon2d (RFC 9106 section 1)",
	);
	for (const name of ["scrypt", "argon2d", "argon2i", "argon2id"] as const) {
		assert.equal(traits[name].tunableCost, true, `${name} has cost parameters`);
	}
});

test("the picks follow the OWASP Password Storage Cheat Sheet", () => {
	assert.equal(forNewStore, "argon2id", "a new store uses Argon2id; bcrypt is for legacy systems (OWASP Password Storage Cheat Sheet)");
	assert.equal(forFips, "pbkdf2-sha256", "FIPS-140 deployments use PBKDF2 with HMAC-SHA-256 (OWASP Password Storage Cheat Sheet)");
});
