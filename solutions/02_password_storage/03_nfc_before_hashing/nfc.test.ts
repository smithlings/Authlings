import assert from "node:assert/strict";
import { test } from "node:test";
import { hashPassword, preparePassword, verifyPassword } from "./nfc.ts";

export const shipped_failure = "normalize to NFC before hashing";

// "caf\u00e9" has the precomposed letter, "cafe\u0301" the e plus a combining acute.
const composed = "un caf\u00e9 au lait sur la terrasse";
const decomposed = "un cafe\u0301 au lait sur la terrasse";

test("a password typed with a combining accent verifies against the precomposed one", () => {
	assert.notEqual(composed, decomposed, "the two forms differ as strings");
	const record = hashPassword(composed);
	assert.equal(
		verifyPassword(record, decomposed),
		true,
		"e plus a combining acute must verify against the precomposed letter: normalize to NFC before hashing (RFC 8265 section 4.2.2)",
	);
	assert.equal(verifyPassword(hashPassword(decomposed), composed), true, "and the other way round");
});

test("preparePassword returns the NFC form", () => {
	assert.equal(preparePassword(decomposed), composed, "NFC composes e and U+0301 into U+00E9 (RFC 8265 section 4.2.2, rule 4)");
});

test("normalizing does not fold case", () => {
	const record = hashPassword(composed);
	assert.equal(
		verifyPassword(record, composed.toUpperCase()),
		false,
		"OpaqueString has no case mapping rule: folding case would accept wrong passwords (RFC 8265 section 4.2.2, rule 3)",
	);
});
