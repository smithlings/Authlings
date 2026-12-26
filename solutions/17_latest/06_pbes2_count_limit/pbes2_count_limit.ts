// A PBES2 JWE tells the recipient how many PBKDF2 rounds to run, in its
// "p2c" header. The sender picks the number, so one token with p2c of two
// billion ties up a CPU for minutes (CVE-2023-52428, Nimbus JOSE+JWT).
// Check the count before deriving anything. RFC 8725bis (draft -10) section
// 3.13 takes OWASP's 600,000 rounds and says: "Rejecting inputs with a p2c
// (PBES2 Count) value larger than twice that figure is RECOMMENDED".
// RFC 7518 section 4.8.1.2: p2c is "a positive JSON integer", and "A
// minimum iteration count of 1000 is RECOMMENDED".
//
//	if (!Number.isSafeInteger(n) || n < 1) throw new RangeError("count");
//
// TODO:
//  1. Refuse a p2c above MAX_P2C, as the code already refuses one below
//     MIN_P2C.

export const MIN_P2C = 1000;
export const MAX_P2C = 1_200_000;

/** The PBKDF2 iteration count to use for this JWE header, or a RangeError before any work is done. */
export function pbes2Count(header: Record<string, unknown>): number {
	const p2c = header.p2c;
	if (typeof p2c !== "number" || !Number.isSafeInteger(p2c)) throw new RangeError("p2c must be an integer");
	if (p2c < MIN_P2C || p2c > MAX_P2C) throw new RangeError(`p2c must be between ${MIN_P2C} and ${MAX_P2C}`);
	return p2c;
}
