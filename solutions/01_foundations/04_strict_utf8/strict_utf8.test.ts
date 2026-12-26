import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeUtf8 } from "./strict_utf8.ts";

export const shipped_failure = "must be refused, not turned into U+FFFD";

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

test("malformed bytes are refused, so two byte strings cannot decode to one text", () => {
	assert.throws(
		() => decodeUtf8(bytes(0x7b, 0xff, 0x7d)),
		"0xFF is not UTF-8 and must be refused, not turned into U+FFFD (RFC 3629 section 3)",
	);
	assert.throws(
		() => decodeUtf8(bytes(0x7b, 0xfe, 0x7d)),
		"0xFE is not UTF-8 and must be refused, not turned into U+FFFD (RFC 3629 section 3)",
	);
});

test("an encoded lone surrogate is refused", () => {
	assert.throws(
		() => decodeUtf8(bytes(0xed, 0xa0, 0x80)),
		"ED A0 80 encodes the surrogate U+D800, which UTF-8 forbids (RFC 3629 section 3)",
	);
});

test("an overlong encoding is refused", () => {
	assert.throws(() => decodeUtf8(bytes(0xc0, 0xaf)), 'C0 AF is an overlong "/", which UTF-8 forbids (RFC 3629 section 3)');
});

test("a truncated sequence is refused", () => {
	assert.throws(() => decodeUtf8(bytes(0x61, 0xe2, 0x9c)), "E2 9C is the start of a three-byte sequence with no end (RFC 3629 section 4)");
});

test("a leading byte order mark is refused, not dropped", () => {
	const withBom = new Uint8Array([0xef, 0xbb, 0xbf, ...utf8('{"sub":"user-42"}')]);
	assert.throws(() => decodeUtf8(withBom), "a JSON text must not start with a byte order mark (RFC 8259 section 8.1)");
});

test("well-formed UTF-8 decodes unchanged", () => {
	const text = '{"name":"Zo\u00eb","mark":"\u2713","emoji":"\u{1f511}"}';
	assert.equal(decodeUtf8(utf8(text)), text, "valid multibyte UTF-8 decodes to the same text (RFC 3629 section 3)");
	assert.equal(decodeUtf8(new Uint8Array(0)), "", "no bytes is the empty text");
});
