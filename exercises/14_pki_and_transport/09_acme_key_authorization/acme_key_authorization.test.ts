import assert from "node:assert/strict";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { type Jwk, keyAuthorization, thumbprint, validateHttp01 } from "./acme_key_authorization.ts";

export const shipped_failure = "a response made for another account key must be refused";

// RFC 7638 section 3.1: the example RSA key and its SHA-256 thumbprint.
const rfc7638Key: Jwk = {
	kty: "RSA",
	n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	e: "AQAB",
};

async function accountKey(): Promise<Jwk> {
	const { publicKey } = await es256KeyPair();
	const jwk = await crypto.subtle.exportKey("jwk", publicKey);
	if (jwk.kty !== "EC" || jwk.crv === undefined || jwk.x === undefined || jwk.y === undefined) {
		throw new Error("expected an EC public key");
	}
	return { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y };
}

const token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

test("the thumbprint matches the RFC 7638 example", () => {
	assert.equal(thumbprint(rfc7638Key), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
});

test("the key authorization is the token, a dot and the thumbprint", async () => {
	assert.equal(keyAuthorization(token, rfc7638Key), `${token}.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs`);
});

test("the response for the account that asked is accepted", async () => {
	const key = await accountKey();
	const body = keyAuthorization(token, key);
	assert.equal(validateHttp01(token, key, body), true);
	assert.equal(validateHttp01(token, key, `${body}\r\n`), true, "whitespace at the end of the body is ignored (RFC 8555 section 8.3)");
});

test("a response made for another account key must be refused", async () => {
	const owner = await accountKey();
	const attacker = await accountKey();
	// The man in the middle of RFC 8555 section 10.2 replays the owner's
	// order under the attacker's account. The owner's server still answers
	// with the key authorization for the owner's key.
	const ownersFile = keyAuthorization(token, owner);
	assert.equal(
		validateHttp01(token, attacker, ownersFile),
		false,
		"a response made for another account key must be refused: the thumbprint binds it to one account (RFC 8555 section 10.2)",
	);
});

test("a body with only the token, or the wrong token, is refused", async () => {
	const key = await accountKey();
	assert.equal(validateHttp01(token, key, token), false, "the token alone is not a key authorization (RFC 8555 section 8.1)");
	assert.equal(validateHttp01(token, key, `${token}.`), false);
	assert.equal(validateHttp01(token, key, keyAuthorization("another-token", key)), false);
	assert.equal(
		validateHttp01(token, key, ` ${keyAuthorization(token, key)}`),
		false,
		"only trailing whitespace is ignored (RFC 8555 section 8.3)",
	);
});
