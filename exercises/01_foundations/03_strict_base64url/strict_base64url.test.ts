import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeBase64url } from "./strict_base64url.ts";

export const shipped_failure = "a second spelling";

// A token store keyed on the text, as revocation lists and replay caches are.
const revoked = new Set(["eyJzdWIiOiJ1c2VyLTQyIn0_w"]);

function accept(token: string): boolean {
	if (revoked.has(token)) return false;
	decodeBase64url(token);
	return true;
}

test("a revoked token cannot come back under a second spelling", () => {
	// "_x" carries the same byte as "_w": only the unused low bits differ.
	assert.throws(
		() => accept("eyJzdWIiOiJ1c2VyLTQyIn0_x"),
		'"..._x" decodes to the same bytes as the revoked "..._w"; a second spelling must be refused (RFC 4648 section 3.5)',
	);
});

test("padding, whitespace, the standard alphabet and stray characters are refused", () => {
	const spellings: [string, string][] = [
		["Zg==", "padding (RFC 7515 section 2)"],
		["Zh", "nonzero unused bits (RFC 4648 section 3.5)"],
		["Z g", "whitespace (RFC 7515 section 2)"],
		["Zg\n", "a line break (RFC 7515 section 2)"],
		["+/8", "the standard base64 alphabet (RFC 4648 section 5)"],
		["Zg*", "a character outside the alphabet (RFC 4648 section 3.3)"],
		["Z", "a length that cannot hold a whole byte (RFC 4648 section 4)"],
	];
	for (const [text, why] of spellings) {
		assert.throws(() => decodeBase64url(text), `${JSON.stringify(text)} must be refused: ${why}`);
	}
});

test("canonical text decodes to its bytes", () => {
	assert.deepEqual(decodeBase64url(""), new Uint8Array(0), "the empty string is the empty byte string (RFC 7515 section 2)");
	assert.deepEqual(decodeBase64url("_w"), Uint8Array.of(0xff), '"_w" is 0xff (RFC 4648 section 5)');
	assert.deepEqual(decodeBase64url("-_8"), Uint8Array.of(0xfb, 0xff), '"-_8" is 0xfb 0xff (RFC 4648 section 5)');
	assert.deepEqual(decodeBase64url("Zm9vYmFy"), new TextEncoder().encode("foobar"), '"Zm9vYmFy" is "foobar" (RFC 4648 section 10)');
});
