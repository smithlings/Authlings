// I AM NOT DONE

// A signed JWT is base64url text, not a sealed envelope: anyone who holds
// the token reads its payload, including a log pipeline, a browser
// extension or a proxy. Putting a whole user record in the claims publishes
// the password hash and the TOTP secret with it. RFC 7519 section 12: "A
// JWT may contain privacy-sensitive information. When this is the case,
// measures MUST be taken to prevent disclosure of this information to
// unintended parties." and "Omitting privacy-sensitive information from a
// JWT is the simplest way of minimizing privacy issues."
//
//	const { passwordHash, ...rest } = user; // rest has no passwordHash
//
// TODO:
//  1. Build the claims from the fields a resource server needs: iss, sub,
//     name, iat and exp. Nothing else from the user record goes in.

import { Buffer } from "node:buffer";

export interface User {
	id: string;
	displayName: string;
	email: string;
	passwordHash: string;
	totpSecret: string;
}

const encoder = new TextEncoder();

function segment(value: object): string {
	return Buffer.from(JSON.stringify(value)).toString("base64url");
}

export async function issueToken(user: User, key: CryptoKey, now: () => number): Promise<string> {
	const iat = Math.floor(now() / 1000);
	const claims = { ...user, iss: "https://auth.example.com", sub: user.id, iat, exp: iat + 600 };
	const input = `${segment({ alg: "HS256", typ: "JWT" })}.${segment(claims)}`;
	const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(input));
	return `${input}.${Buffer.from(mac).toString("base64url")}`;
}
