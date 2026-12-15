// A token issuer scans claims for card numbers before it signs them, so a
// bug in a profile field cannot put a card number into a readable payload.
// Luhn alone flags about one digit string in ten, because its check digit is
// a single decimal digit. A Snowflake user ID is a 17 to 19 digit number
// ("snowflake IDs are just numbers with a timestamp", Discord developer
// documentation), so one user in ten is refused a token. A card number also
// has an issuer prefix and a length: Visa starts with 4 and has 13, 16 or
// 19 digits, Mastercard 51 to 55 or 2221 to 2720 and 16 digits, American
// Express 34 or 37 and 15 digits (ISO/IEC 7812 numbering scheme).
//
//	/^3[47]/.test("378282246310005"); // true
//
// TODO:
//  1. In looksLikeCardNumber, require that the digits start with the prefix
//     of a brand whose length they have.

import type { Json } from "../fixtures/tokens.ts";

interface Brand {
	prefix: RegExp;
	lengths: readonly number[];
}

const brands: readonly Brand[] = [
	{ prefix: /^4/, lengths: [13, 16, 19] },
	{ prefix: /^(5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)/, lengths: [16] },
	{ prefix: /^3[47]/, lengths: [15] },
];

export function luhnValid(digits: string): boolean {
	let sum = 0;
	for (let i = 0; i < digits.length; i++) {
		let digit = Number(digits[digits.length - 1 - i]);
		if (i % 2 === 1) {
			digit *= 2;
			if (digit > 9) digit -= 9;
		}
		sum += digit;
	}
	return sum % 10 === 0;
}

export function looksLikeCardNumber(text: string): boolean {
	const digits = text.replace(/[ -]/g, "");
	if (!/^\d+$/.test(digits) || !luhnValid(digits)) return false;
	return brands.some((brand) => brand.prefix.test(digits) && brand.lengths.includes(digits.length));
}

export function containsCardNumber(claims: Json): boolean {
	return Object.values(claims).some((value) => typeof value === "string" && looksLikeCardNumber(value));
}
