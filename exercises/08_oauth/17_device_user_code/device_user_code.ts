// I AM NOT DONE

// In the device flow a TV shows a short code and the user types it on their
// phone. An attacker who can guess codes can approve a login for their own
// device. The code must be short enough to type and wide enough that guessing
// fails. RFC 8628 section 5.1: "If, for instance, one uses an 8-character
// base 20 user code (with roughly 34.5 bits of entropy), the rate-limiting
// interval and validity period would need to only allow 5 attempts in order
// to get the same 2^-32 probability". Section 6.1: use a base 20 alphabet
// that avoids vowels and look-alike characters, so no word forms and 0, O,
// 1, l and I are never confused.
//
//	attemptsPerCode / alphabet.length ** length <= 2 ** -32
//
// TODO:
//  1. Set alphabet, length and attemptsPerCode so that one code can be
//     guessed with probability at most 2^-32, and the alphabet has no vowels
//     and none of 0 O 1 l I.
import { randomInt } from "node:crypto";

export const alphabet = "0123456789";
export const length = 6;
/** How many wrong guesses the server allows before it retires the code. */
export const attemptsPerCode = 5;

export function generateUserCode(pick: (max: number) => number = randomInt): string {
	let code = "";
	for (let i = 0; i < length; i++) code += alphabet[pick(alphabet.length)] ?? "";
	return code;
}
