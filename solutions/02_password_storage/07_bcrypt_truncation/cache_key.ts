// bcrypt reads at most 72 bytes of input and ignores the rest. A key built by
// joining fields therefore stops depending on whatever comes after byte 72.
// Okta's AD/LDAP delegated authentication hashed userId + username + password
// with bcrypt for a cache key; with a username of 52 characters or more the
// password fell past the limit, and any password matched the cache (Okta
// advisory, 1 November 2024). Okta's fix was to switch "from Bcrypt for
// PBKDF2". Here bcryptModel stands in for bcrypt. Keep every field inside the
// 72 bytes by hashing the fields first and giving the hash to bcrypt. A
// SHA-256 digest in base64 is 44 characters whatever it hashes:
//
//	createHash("sha256").update("amara").digest("base64").length; // 44
//
// TODO:
//  1. Make cacheKey depend on the whole password however long the username
//     is, without changing what a short username gives (the key may change,
//     the matching rules may not).
import { createHash, timingSafeEqual } from "node:crypto";
import { bcryptModel } from "./bcrypt_model.ts";

export function cacheKey(userId: string, username: string, password: string, salt: Buffer): Buffer {
	return bcryptModel(
		salt,
		createHash("sha256")
			.update(JSON.stringify([userId, username, password]))
			.digest("base64"),
	);
}

export function matchesCache(cached: Buffer, userId: string, username: string, password: string, salt: Buffer): boolean {
	return timingSafeEqual(cacheKey(userId, username, password, salt), cached);
}
