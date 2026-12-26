import assert from "node:assert/strict";
import { test } from "node:test";
import { ed25519KeyPair } from "#kit/keys.ts";
import { signedAssertion, withNameId } from "../saml_model/world.ts";
import { digestOf, el, response } from "../saml_model/xml.ts";
import { verifyResponse } from "./digest_from_signed_info.ts";

export const shipped_failure = "a DigestValue outside the verified SignedInfo must not be used";

const idp = await ed25519KeyPair();
const signed = await signedAssertion(idp.privateKey, "_a1", "alice@example.com");
const edited = withNameId(signed, "admin@example.com");

test("regression check: the genuine response logs alice in", async () => {
	assert.equal(await verifyResponse(response("_r1", signed), idp.publicKey), "alice@example.com");
});

test("regression check: an edited assertion with no planted digest is refused", async () => {
	assert.equal(
		await verifyResponse(response("_r1", edited), idp.publicKey),
		null,
		"the signed digest no longer matches the edited assertion",
	);
});

test("a planted DigestValue ahead of the signature does not vouch for an edited assertion", async () => {
	const planted = el("samlp:Extensions", {}, el("ds:DigestValue", {}, await digestOf(edited)));
	const doc = response("_r1", planted, edited);
	assert.equal(
		await verifyResponse(doc, idp.publicKey),
		null,
		"a DigestValue outside the verified SignedInfo must not be used (CVE-2024-45409, GitHub Security Lab)",
	);
});
