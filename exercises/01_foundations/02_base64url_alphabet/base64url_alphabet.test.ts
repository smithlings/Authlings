import assert from "node:assert/strict";
import { test } from "node:test";
import { base64url } from "./base64url_alphabet.ts";

export const shipped_failure = "must survive a query string";

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const ascii = (text: string): Uint8Array => new TextEncoder().encode(text);

test("a token survives a query string unchanged", () => {
	// 0xfb 0xff is "+/8=" in standard base64.
	const token = base64url(bytes(0xfb, 0xff, 0x01, 0xfb, 0xef));
	const url = new URL(`https://example.com/download?token=${token}`);
	assert.equal(
		url.searchParams.get("token"),
		token,
		`"${token}" must survive a query string: "+" decodes as a space there, so base64url uses "-" and "_" (RFC 4648 section 5)`,
	);
});

test("every plus sign and every slash is replaced", () => {
	assert.equal(base64url(bytes(0xfb, 0xef, 0xbe, 0xfb, 0xef, 0xbe)), "--------", 'every "+" becomes "-" (RFC 4648 section 5, Table 2)');
	assert.equal(base64url(bytes(0xff, 0xff, 0xff, 0xff, 0xff, 0xff)), "________", 'every "/" becomes "_" (RFC 4648 section 5, Table 2)');
});

test("the RFC 4648 section 10 vectors, without padding", () => {
	const vectors: [string, string][] = [
		["", ""],
		["f", "Zg"],
		["fo", "Zm8"],
		["foo", "Zm9v"],
		["foob", "Zm9vYg"],
		["fooba", "Zm9vYmE"],
		["foobar", "Zm9vYmFy"],
	];
	for (const [input, expected] of vectors) {
		assert.equal(base64url(ascii(input)), expected, `"${input}" encodes as "${expected}": JOSE omits trailing "=" (RFC 7515 section 2)`);
	}
});
