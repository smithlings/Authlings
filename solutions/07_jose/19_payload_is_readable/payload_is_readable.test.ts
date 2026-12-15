import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { hs256Key } from "#kit/keys.ts";
import { decodeClaims, start } from "../fixtures/tokens.ts";
import { issueToken, type User } from "./payload_is_readable.ts";

export const shipped_failure = "anything in the payload is readable by anyone";

const user: User = {
	id: "user-4821",
	displayName: "Sam Rivera",
	email: "sam@example.com",
	passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$1kYpWc1gM0a9M7iQ1kG5mS2m3Wk0iV8zQ7d0pF4Yl2A",
	totpSecret: "JBSWY3DPEHPK3PXP",
};

test("the payload carries no secret from the user record", async () => {
	const token = await issueToken(user, await hs256Key(), createClock(start).now);
	const text = Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8");
	assert.ok(
		!text.includes(user.passwordHash),
		"anything in the payload is readable by anyone: the password hash must not be in it (RFC 7519 section 12)",
	);
	assert.ok(!text.includes(user.totpSecret), "the TOTP secret must not be in the payload (RFC 7519 section 12)");
});

test("the payload holds only the claims a resource server needs", async () => {
	const claims = decodeClaims(await issueToken(user, await hs256Key(), createClock(start).now));
	assert.deepEqual(
		Object.keys(claims).sort(),
		["exp", "iat", "iss", "name", "sub"],
		"claims are iss, sub, name, iat and exp, and no field of the record goes along by default",
	);
	assert.equal(claims.sub, "user-4821", "the subject is the user id");
});

test("the token is signed over header and payload", async () => {
	const key = await hs256Key();
	const token = await issueToken(user, key, createClock(start).now);
	const [header = "", payload = "", signature = ""] = token.split(".");
	assert.ok(
		await crypto.subtle.verify("HMAC", key, Buffer.from(signature, "base64url"), new TextEncoder().encode(`${header}.${payload}`)),
		"the signature is HS256 over the signing input",
	);
});
