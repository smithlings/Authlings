// A strict decoder gives each byte string one spelling. Node's
// Buffer.from(text, "base64url") is lenient: it accepts "=" padding and the
// standard "+" and "/", skips spaces and stray characters, and ignores the
// unused low bits of the last character, so "_w" and "_x" both decode to
// 0xff. A denylist of revoked tokens, a replay cache or a log search keyed on
// the token text then misses a second spelling of the same signed bytes.
//
// RFC 4648 section 3.5: "If this property do not hold, there is no canonical
// representation of base-encoded data, and multiple base-encoded strings can
// be decoded to the same binary data." RFC 7515 section 2 also rules out
// padding, "line breaks, whitespace, or other additional characters".
//
//	Buffer.from([0xff]).toString("base64url"); // "_w", the one spelling of 0xff
//
// TODO:
//  1. Refuse any text that is not the one spelling of the bytes it decodes
//     to.
export function decodeBase64url(text: string): Uint8Array {
	const bytes = Buffer.from(text, "base64url");
	if (bytes.toString("base64url") !== text) {
		throw new Error(`"${text}" is not the canonical base64url spelling of its bytes`);
	}
	return new Uint8Array(bytes);
}
