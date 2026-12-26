// I AM NOT DONE

// An ACME CA checks domain control by fetching a file from the domain. If
// it checks only the token, a man in the middle on the ACME connection
// replays the domain owner's order under its own account key, forwards the
// challenge, and the owner's file wins the certificate for the attacker's
// key (RFC 8555 section 10.2). The file must carry the account key's
// thumbprint. RFC 8555 section 8.1: "keyAuthorization = token || '.' ||
// base64url(Thumbprint(accountKey))", with the RFC 7638 SHA-256
// thumbprint. Section 8.3: the CA "SHOULD ignore whitespace characters at
// the end of the body" and compares the rest with the key authorization
// it computed itself.
//
//	keyAuthorization(token, accountKey)  // "LoqXcYV8...jxAjEuX0.9jg46WB3..."
//
// TODO:
//  1. Make validateHttp01 compare the body with the key authorization for
//     the account that asked, which means more than its token.
import { createHash } from "node:crypto";

export type Jwk =
	{ kty: "EC"; crv: string; x: string; y: string } | { kty: "OKP"; crv: string; x: string } | { kty: "RSA"; e: string; n: string };

// RFC 7638 section 3.2: only the required members, in lexicographic order.
function requiredMembers(jwk: Jwk): Record<string, string> {
	switch (jwk.kty) {
		case "EC":
			return { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
		case "OKP":
			return { crv: jwk.crv, kty: jwk.kty, x: jwk.x };
		case "RSA":
			return { e: jwk.e, kty: jwk.kty, n: jwk.n };
	}
}

export function thumbprint(jwk: Jwk): string {
	return createHash("sha256")
		.update(JSON.stringify(requiredMembers(jwk)))
		.digest("base64url");
}

export function keyAuthorization(token: string, accountKey: Jwk): string {
	return `${token}.${thumbprint(accountKey)}`;
}

export function validateHttp01(token: string, accountKey: Jwk, body: string): boolean {
	const [expectedToken] = keyAuthorization(token, accountKey).split(".");
	return body.trimEnd().split(".")[0] === expectedToken;
}
