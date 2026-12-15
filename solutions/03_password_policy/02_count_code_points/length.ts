// Length is counted in Unicode code points, not in the UTF-16 code units that
// String.length counts, so an emoji is one character, not two. Counted in
// units, a 14-key password meets a 15 minimum and a 64-key passphrase is
// refused as too long. NIST SP 800-63B-4 section 3.1.1.2: "Each Unicode code
// point SHALL be counted as a single character when evaluating password
// length." Normalize to NFC first, so "e" plus a combining accent counts
// once, as it does when hashed (chapter 02, exercise 03).
//
//	[..."a\u{1F511}"].length;  // 2, while "a\u{1F511}".length is 3
//
// TODO:
//  1. Return the number of code points of the NFC form of the password.

export const MIN_LENGTH = 15;
export const MAX_LENGTH = 64;

export function passwordLength(password: string): number {
	return [...password.normalize("NFC")].length;
}

export type LengthVerdict = "ok" | "too short" | "too long";

export function checkLength(password: string): LengthVerdict {
	const length = passwordLength(password);
	if (length < MIN_LENGTH) return "too short";
	if (length > MAX_LENGTH) return "too long";
	return "ok";
}
