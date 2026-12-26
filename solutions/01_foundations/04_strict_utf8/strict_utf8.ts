// The default TextDecoder never fails. It turns every malformed sequence
// into U+FFFD and drops a leading byte order mark, so different byte strings
// decode to the same text: 0xFF and 0xFE both become U+FFFD, an encoded lone
// surrogate (ED A0 80) does too, and a claims set with a BOM reads the same
// as one without. Code that signs, hashes or deduplicates the bytes and then
// trusts the text is open to these collisions, and two parsers that disagree
// on the BOM disagree on the document.
//
// RFC 3629 section 3: "Implementations of the decoding algorithm above MUST
// protect against decoding invalid sequences." RFC 8259 section 8.1:
// "Implementations MUST NOT add a byte order mark (U+FEFF) to the beginning
// of a networked-transmitted JSON text." RFC 8725 section 3.7 holds JWTs to
// UTF-8 the same way.
//
//	new TextDecoder("utf-8", { ignoreBOM: true }); // keeps a BOM as "\uFEFF"
//
// TODO:
//  1. Throw on malformed bytes instead of replacing them.
//  2. Throw on a leading byte order mark instead of dropping it.
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function decodeUtf8(bytes: Uint8Array): string {
	const text = decoder.decode(bytes);
	if (text.startsWith("\uFEFF")) throw new Error("UTF-8 text must not start with a byte order mark");
	return text;
}
