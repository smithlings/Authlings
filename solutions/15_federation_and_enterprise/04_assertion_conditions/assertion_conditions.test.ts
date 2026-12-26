import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { ed25519KeyPair } from "#kit/keys.ts";
import { ACS, NOT_ON_OR_AFTER, SP, signedAssertion } from "../saml_model/world.ts";
import { response } from "../saml_model/xml.ts";
import { consumeResponse } from "./assertion_conditions.ts";

export const shipped_failure = "InResponseTo must name an AuthnRequest this SP sent";

const idp = await ed25519KeyPair();
const clock = createClock(Date.parse("2026-12-01T12:00:00.000Z"));

async function attempt(
	inResponseTo: string | undefined,
	extra: { audience?: string; recipient?: string } = {},
	sent: string[] = ["_req1"],
): Promise<string | null> {
	const assertion = await signedAssertion(idp.privateKey, "_a1", "alice@example.com", {
		...extra,
		...(inResponseTo === undefined ? {} : { inResponseTo }),
	});
	return consumeResponse(response("_r1", assertion), idp.publicKey, {
		audience: SP,
		recipient: ACS,
		pending: new Set(sent),
		now: clock.now,
	});
}

test("regression check: an answer to this SP's request logs alice in", async () => {
	assert.equal(await attempt("_req1"), "alice@example.com");
});

test("regression check: an assertion for another audience is refused", async () => {
	assert.equal(
		await attempt("_req1", { audience: "https://other.example.org/metadata" }),
		null,
		"Audience must contain this SP (SAML Core section 2.5.1.4)",
	);
});

test("regression check: an assertion for another ACS URL is refused", async () => {
	assert.equal(
		await attempt("_req1", { recipient: "https://other.example.org/acs" }),
		null,
		"Recipient must be this ACS URL (SAML Profiles section 4.1.4.3)",
	);
});

test("regression check: an assertion is refused when NotOnOrAfter has been reached", async () => {
	clock.set(Date.parse(NOT_ON_OR_AFTER));
	assert.equal(await attempt("_req1"), null, "NotOnOrAfter ends the validity interval (SAML Core section 2.5.1.2)");
	clock.set(Date.parse("2026-12-01T12:00:00.000Z"));
});

test("an unsolicited assertion with no InResponseTo is refused", async () => {
	assert.equal(await attempt(undefined), null, "InResponseTo must name an AuthnRequest this SP sent (SAML Profiles section 4.1.4.3)");
});

test("an assertion answering a request this SP never sent is refused", async () => {
	assert.equal(await attempt("_req9"), null, "InResponseTo must name an AuthnRequest this SP sent (SAML Profiles section 4.1.4.3)");
});

test("an answer is accepted once", async () => {
	const assertion = await signedAssertion(idp.privateKey, "_a1", "alice@example.com", { inResponseTo: "_req1" });
	const expected = { audience: SP, recipient: ACS, pending: new Set(["_req1"]), now: clock.now };
	assert.equal(await consumeResponse(response("_r1", assertion), idp.publicKey, expected), "alice@example.com");
	assert.equal(
		await consumeResponse(response("_r1", assertion), idp.publicKey, expected),
		null,
		"a replayed assertion must not log in twice (SAML Profiles section 4.1.4.5)",
	);
});
