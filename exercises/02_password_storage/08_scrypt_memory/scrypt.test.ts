import assert from "node:assert/strict";
import { test } from "node:test";
import { memoryBytes, scrypt } from "./scrypt.ts";

export const shipped_failure = "set maxmem";

test("the RFC 7914 section 12 vector", () => {
	const tag = scrypt("pleaseletmein", Buffer.from("SodiumChloride"), { N: 16384, r: 8, p: 1 }, 64);
	assert.equal(
		tag.toString("hex"),
		"7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
	);
});

test("memory is 128 * N * r bytes", () => {
	assert.equal(memoryBytes({ N: 2 ** 14, r: 8 }), 16 * 1024 * 1024, "N=2^14, r=8 is 16 MiB");
	assert.equal(
		memoryBytes({ N: 2 ** 17, r: 8 }),
		128 * 1024 * 1024,
		"the OWASP minimum N=2^17, r=8 is 128 MiB (OWASP Password Storage Cheat Sheet)",
	);
});

test("parameters that need more than Node's 32 MiB default still run", () => {
	let tag: Buffer | undefined;
	try {
		tag = scrypt("correct horse battery staple", Buffer.from("0123456789abcdef"), { N: 2 ** 15, r: 8, p: 1 });
	} catch (error) {
		assert.fail(`N=2^15, r=8 needs 128 * r * (N + p + 2) bytes: set maxmem or Node refuses it (${(error as Error).message})`);
	}
	assert.equal(tag.length, 32);
});

test("a different salt gives a different tag", () => {
	const params = { N: 2 ** 10, r: 8, p: 1 };
	assert.notDeepEqual(
		scrypt("letmein2024", Buffer.from("saltsaltsaltsalt"), params),
		scrypt("letmein2024", Buffer.from("SALTsaltsaltsalt"), params),
	);
});
