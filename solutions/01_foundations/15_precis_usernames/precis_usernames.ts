// Two usernames that look or fold alike must not be two accounts, and
// canonicalising a name twice must give the same result as once. Spotify's
// 2013 hijack (engineering blog, "Creative usernames") came from a canonical
// form that changed on a second pass: a name written in modifier letters
// such as U+1D2E reset the real bigbird's password. Here NFKC runs after
// lowercasing and turns U+1D2E into an uppercase "B", so a second pass gives
// a different name. PRECIS refuses such characters instead of folding them.
//
// RFC 8265 section 3.3 (UsernameCaseMapped): width-map, check the
// IdentifierClass, lowercase, then NFC. RFC 8264 section 9.17: HasCompat,
// "toNFKC(cp) != cp", is disallowed in IdentifierClass.
//
//	"\uFB01le".normalize("NFKC") !== "\uFB01le"; // a ligature is refused
//
// TODO:
//  1. Map fullwidth ASCII to ASCII, refuse any other code point that NFKC
//     would change, lowercase, then NFC.
export class UsernameError extends Error {}

// Width mapping for the fullwidth ASCII block (RFC 8265 section 3.3.1).
function widthMap(text: string): string {
	return text.replace(/[\uff01-\uff5e]/g, (c) => String.fromCodePoint((c.codePointAt(0) as number) - 0xfee0));
}

export function canonicalUsername(input: string): string {
	if (input === "") throw new UsernameError("a username is not empty");
	const mapped = widthMap(input);
	for (const char of mapped) {
		const ascii = /^[\u0021-\u007e]$/.test(char);
		const letterOrDigit = /^[\p{L}\p{N}\p{M}]$/u.test(char);
		if (!ascii && !letterOrDigit) throw new UsernameError(`U+${(char.codePointAt(0) as number).toString(16)} is not allowed in a username`);
		if (char.normalize("NFKC") !== char)
			throw new UsernameError(`U+${(char.codePointAt(0) as number).toString(16)} would be folded, so it is refused`);
	}
	return mapped.toLowerCase().normalize("NFC");
}
