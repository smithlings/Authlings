// at_hash lets an ID token vouch for the access token that arrived with it. It
// is the left-most half of the access token's hash, and c_hash does the same
// for an authorization code.
// Attack: access token injection (RFC 9700 section 4.6). The attacker replaces
// the access token in a response, and the at_hash in the signed ID token no
// longer matches it.
// OpenID Connect Core 1.0 section 3.1.3.6: at_hash is "the base64url encoding
// of the left-most half of the hash of the octets of the ASCII representation of
// the access_token value, where the hash algorithm used is the hash algorithm
// used in the alg Header Parameter of the ID Token's JOSE Header."
//
//	createHash("sha256").update(value, "ascii").digest()   // 32 bytes
//
// TODO:
//  1. Return only the left-most half of the digest, base64url encoded. SHA-256
//     gives 16 bytes, SHA-384 gives 24 and SHA-512 gives 32.
import { createHash, timingSafeEqual } from "node:crypto";

const hashes: Readonly<Record<string, string>> = {
	HS256: "sha256",
	RS256: "sha256",
	ES256: "sha256",
	PS256: "sha256",
	HS384: "sha384",
	RS384: "sha384",
	ES384: "sha384",
	PS384: "sha384",
	HS512: "sha512",
	RS512: "sha512",
	ES512: "sha512",
	PS512: "sha512",
};

/** The at_hash of an access token, or the c_hash of a code, for an ID token signed with alg. */
export function halfHash(value: string, alg: string): string {
	const hash = hashes[alg];
	if (hash === undefined) throw new RangeError(`no hash is defined for alg ${alg}`);
	const digest = createHash(hash).update(value, "ascii").digest();
	return digest.subarray(0, digest.length / 2).toString("base64url");
}

/** True when the at_hash claim of an ID token matches the access token that came with it. */
export function atHashMatches(atHash: string, accessToken: string, alg: string): boolean {
	const expected = Buffer.from(halfHash(accessToken, alg));
	const received = Buffer.from(atHash);
	return expected.length === received.length && timingSafeEqual(expected, received);
}
