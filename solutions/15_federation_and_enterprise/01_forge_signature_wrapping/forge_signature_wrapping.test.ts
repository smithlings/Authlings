import assert from "node:assert/strict";
import { test } from "node:test";
import { ed25519KeyPair } from "#kit/keys.ts";
import { signedAssertion, withNameId } from "../saml_model/world.ts";
import { findById, response, serialize } from "../saml_model/xml.ts";
import { forge, verifyResponse } from "./forge_signature_wrapping.ts";

export const shipped_failure = "the wrapped response must log the attacker in as admin";

const idp = await ed25519KeyPair();
const signed = await signedAssertion(idp.privateKey, "_a1", "alice@example.com");
const captured = response("_r1", signed);

test("regression check: the genuine response logs alice in", async () => {
	assert.equal(await verifyResponse(captured, idp.publicKey), "alice@example.com", "a response signed by the IdP is accepted");
});

test("regression check: editing the signed assertion breaks the signature", async () => {
	const edited = response("_r1", withNameId(signed, "admin@example.com"));
	assert.equal(await verifyResponse(edited, idp.publicKey), null, "the digest covers the NameID, so an edit is refused");
});

test("a wrapped response logs the attacker in as admin", async () => {
	const forged = forge(captured);
	assert.equal(
		await verifyResponse(forged, idp.publicKey),
		"admin@example.com",
		"the wrapped response must log the attacker in as admin: the first assertion is unsigned, the signed one still verifies (SAML Core section 5.4.2)",
	);
});

test("regression check: the forged response carries the signed assertion unchanged", () => {
	const forged = forge(captured);
	const original = findById(forged, "_a1")[0];
	assert.ok(original !== undefined, "the signed assertion must stay in the response");
	assert.equal(serialize(original), serialize(signed), "the forgery works without editing the signed assertion");
});
