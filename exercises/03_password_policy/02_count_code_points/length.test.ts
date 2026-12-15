import assert from "node:assert/strict";
import { test } from "node:test";
import { checkLength, passwordLength } from "./length.ts";

export const shipped_failure = "one code point";

const section = "NIST SP 800-63B-4 section 3.1.1.2";
const key = "\u{1F511}";

test("ASCII characters count one each", () => {
	assert.equal(passwordLength("correct horse"), 13);
});

test("an emoji counts as one code point, not two UTF-16 units", () => {
	assert.equal(passwordLength(key), 1, `an emoji is one code point, so it counts once (${section})`);
});

test("a letter and a combining accent count once after NFC", () => {
	assert.equal(passwordLength("cafe\u0301"), 4, `NFC joins the accent to its letter before counting (${section})`);
});

test("14 emoji are too short for a 15 minimum", () => {
	assert.equal(
		checkLength(key.repeat(14)),
		"too short",
		`14 code points are below the minimum of 15, whatever their UTF-16 length (${section})`,
	);
	assert.equal(checkLength(key.repeat(15)), "ok");
});

test("64 emoji fit a maximum of 64", () => {
	assert.equal(checkLength(key.repeat(64)), "ok", `a verifier should permit 64 characters, counted as code points (${section})`);
});

test("65 code points are too long", () => {
	assert.equal(checkLength("a".repeat(65)), "too long");
});
