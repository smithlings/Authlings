import { createHash } from "node:crypto";

/**
 * A MODEL of bcrypt, not bcrypt. It reproduces one property only: the input
 * is cut to its first 72 bytes before it is used (OWASP: "bcrypt has a
 * maximum length input length of 72 bytes for most implementations"). It has
 * none of bcrypt's cost, so never store a password with it. authlings has no
 * bcrypt dependency; this stands in for one.
 */
export function bcryptModel(salt: Buffer, input: string): Buffer {
	const first72 = Buffer.from(input, "utf8").subarray(0, 72);
	return createHash("sha256").update(salt).update(first72).digest();
}
