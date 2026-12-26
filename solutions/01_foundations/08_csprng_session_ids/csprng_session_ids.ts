// A session ID is a bearer credential: whoever presents it is the user. It
// has to come from a cryptographically secure generator, because the last
// exercise predicted IDs from a fast one, and Math.random is the same kind
// of generator. It also needs at least 128 random bits, so that guessing any
// one of millions of live sessions stays out of reach. crypto.randomBytes
// reads the operating system's CSPRNG.
//
// RFC 6749 section 10.10: "The probability of an attacker guessing generated
// tokens (and other credentials not intended for handling by end-users)
// MUST be less than or equal to 2^(-128)".
//
//	import { randomBytes } from "node:crypto";
//	randomBytes(4).toString("hex"); // 32 random bits as 8 hex digits
//
// TODO:
//  1. Build the ID from at least 16 bytes of crypto.randomBytes, encoded as
//     base64url.
import { randomBytes } from "node:crypto";

export function newSessionId(): string {
	return randomBytes(32).toString("base64url");
}
