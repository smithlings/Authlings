// A JWK thumbprint names a public key by hashing it, so a token can say
// which key it is bound to (`cnf.jkt`). Two parties only agree on the hash
// if they hash the same bytes: the required members only, sorted by name,
// with no whitespace. Hash the JSON as it arrived and the same key gets a
// new name whenever a client adds `kid` or reorders members.
//
// Spec: RFC 7638 section 3.2: "Only the required members of a key's
// representation are used"; section 3.3: they are "ordered lexicographically
// by the Unicode code points of the member names." Vectors: RFC 7638
// section 3.1, RFC 9449 figure 4, RFC 8037 appendix A.3.
//
//	JSON.stringify({ b: 1, a: 2 })                  // '{"b":1,"a":2}', insertion order
//	Object.fromEntries(names.map((n) => [n, jwk[n]]))
//
// TODO:
//  1. Hash only the REQUIRED members for the key's kty, in the listed order,
//     and refuse a key that lacks one of them.
const REQUIRED: Record<string, readonly string[]> = {
	EC: ["crv", "kty", "x", "y"],
	OKP: ["crv", "kty", "x"],
	RSA: ["e", "kty", "n"],
};

export async function jwkThumbprint(jwk: Record<string, unknown>): Promise<string> {
	const members = REQUIRED[String(jwk.kty)];
	if (members === undefined) throw new Error(`no thumbprint is defined here for kty ${String(jwk.kty)}`);
	const picked = members.map((name) => {
		const value = jwk[name];
		if (typeof value !== "string") throw new Error(`the JWK is missing its ${name} member`);
		return [name, value];
	});
	const input = JSON.stringify(Object.fromEntries(picked));
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
	return Buffer.from(digest).toString("base64url");
}
