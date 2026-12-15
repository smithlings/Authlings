// Verbatim data from RFC 4226 Appendix D, Tables 1 and 2 (the secret is the
// ASCII string the RFC gives). Do not edit it: it is what your code is checked against.

export const secret = "12345678901234567890";

export interface HotpVector {
	count: number;
	/** Table 1: HMAC-SHA-1(secret, count) in hexadecimal. */
	hmac: string;
	/** Table 2: the truncated value in hexadecimal, as printed (a leading zero digit is not shown). */
	truncatedHex: string;
	/** Table 2: the truncated value in decimal. */
	truncatedDecimal: string;
	/** Table 2: the HOTP value. */
	hotp: string;
}

export const hotpVectors: readonly HotpVector[] = [
	{ count: 0, hmac: "cc93cf18508d94934c64b65d8ba7667fb7cde4b0", truncatedHex: "4c93cf18", truncatedDecimal: "1284755224", hotp: "755224" },
	{ count: 1, hmac: "75a48a19d4cbe100644e8ac1397eea747a2d33ab", truncatedHex: "41397eea", truncatedDecimal: "1094287082", hotp: "287082" },
	{ count: 2, hmac: "0bacb7fa082fef30782211938bc1c5e70416ff44", truncatedHex: "82fef30", truncatedDecimal: "137359152", hotp: "359152" },
	{ count: 3, hmac: "66c28227d03a2d5529262ff016a1e6ef76557ece", truncatedHex: "66ef7655", truncatedDecimal: "1726969429", hotp: "969429" },
	{ count: 4, hmac: "a904c900a64b35909874b33e61c5938a8e15ed1c", truncatedHex: "61c5938a", truncatedDecimal: "1640338314", hotp: "338314" },
	{ count: 5, hmac: "a37e783d7b7233c083d4f62926c7a25f238d0316", truncatedHex: "33c083d4", truncatedDecimal: "868254676", hotp: "254676" },
	{ count: 6, hmac: "bc9cd28561042c83f219324d3c607256c03272ae", truncatedHex: "7256c032", truncatedDecimal: "1918287922", hotp: "287922" },
	{ count: 7, hmac: "a4fb960c0bc06e1eabb804e5b397cdc4b45596fa", truncatedHex: "4e5b397", truncatedDecimal: "82162583", hotp: "162583" },
	{ count: 8, hmac: "1b3c89f65e6c9e883012052823443f048b4332db", truncatedHex: "2823443f", truncatedDecimal: "673399871", hotp: "399871" },
	{ count: 9, hmac: "1637409809a679dc698207310c8c7fc07290d9e5", truncatedHex: "2679dc69", truncatedDecimal: "645520489", hotp: "520489" },
];
