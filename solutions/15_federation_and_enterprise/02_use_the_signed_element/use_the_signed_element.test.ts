import assert from "node:assert/strict";
import { test } from "node:test";
import { ed25519KeyPair } from "#kit/keys.ts";
import { fields, signedAssertion } from "../saml_model/world.ts";
import { assertion, response } from "../saml_model/xml.ts";
import { verifyResponse } from "./use_the_signed_element.ts";

export const shipped_failure = "the subject must come from the signed assertion";

const idp = await ed25519KeyPair();
const signed = await signedAssertion(idp.privateKey, "_a1", "alice@example.com");
const attacker = assertion(fields("_attacker", "admin@example.com"));

test("regression check: the genuine response logs alice in", async () => {
	assert.equal(await verifyResponse(response("_r1", signed), idp.publicKey), "alice@example.com");
});

test("a wrapped response yields the signed assertion's subject", async () => {
	const wrapped = response("_r1", attacker, signed);
	assert.equal(
		await verifyResponse(wrapped, idp.publicKey),
		"alice@example.com",
		"the subject must come from the signed assertion, not from the first assertion in the document (SAML Core section 5.4.2)",
	);
});

test("regression check: a second element with the signed ID is refused", async () => {
	const twin = assertion(fields("_a1", "admin@example.com"));
	assert.equal(
		await verifyResponse(response("_r1", signed, twin), idp.publicKey),
		null,
		"an ID that resolves to two elements names no element",
	);
});
