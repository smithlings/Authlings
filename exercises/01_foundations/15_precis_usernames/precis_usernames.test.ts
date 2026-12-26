import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalUsername, UsernameError } from "./precis_usernames.ts";

export const shipped_failure = "must be refused, not folded";

// Written as escapes so that the source holds no look-alike characters.
const spotifyBigBird = "\u1d2e\u1d35\u1d33\u1d2e\u1d35\u1d3f\u1d30";
const fiLigature = "\ufb01le";
const fullwidthAlice = "\uff21\uff2c\uff29\uff23\uff25";

test("compatibility characters are refused, not folded (Spotify, 2013)", () => {
	assert.throws(
		() => canonicalUsername(spotifyBigBird),
		UsernameError,
		"the modifier letters behind BIGBIRD must be refused, not folded: HasCompat is disallowed (RFC 8264 section 9.17)",
	);
	assert.throws(() => canonicalUsername(fiLigature), UsernameError, "a ligature must be refused, not folded (RFC 8264 section 9.17)");
	assert.throws(() => canonicalUsername("\u2460"), UsernameError, "a circled digit must be refused, not folded (RFC 8264 section 9.17)");
});

test("fullwidth forms are mapped to their ASCII forms", () => {
	assert.equal(canonicalUsername(fullwidthAlice), "alice", "width mapping runs first (RFC 8265 section 3.3.1)");
	assert.equal(canonicalUsername("Alice"), "alice", "UsernameCaseMapped lowercases (RFC 8265 section 3.3)");
});

test("canonically equivalent spellings are one username", () => {
	assert.equal(
		canonicalUsername("Jos\u00e9"),
		canonicalUsername("Jose\u0301"),
		"NFC makes composed and decomposed forms equal (RFC 8265 section 3.3)",
	);
	assert.equal(canonicalUsername("Jose\u0301"), "jos\u00e9", "the result is the composed, lowercase form");
});

test("canonicalising a canonical username changes nothing", () => {
	for (const input of ["alice", "Alice", fullwidthAlice, "Jose\u0301", "\u0130stanbul", "user_42", "\u00dfeta"]) {
		const once = canonicalUsername(input);
		assert.equal(canonicalUsername(once), once, `${JSON.stringify(input)} must reach a fixed point in one pass (RFC 8264 section 7)`);
	}
});

test("empty names and names with spaces or controls are refused", () => {
	for (const input of ["", "a b", "tab\there", "nul\u0000", "\u00a0", "a\u200bb"]) {
		assert.throws(
			() => canonicalUsername(input),
			UsernameError,
			`${JSON.stringify(input)} is not in IdentifierClass (RFC 8264 section 4.2)`,
		);
	}
});
