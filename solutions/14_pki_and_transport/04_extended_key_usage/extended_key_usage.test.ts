import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { usableFor } from "./extended_key_usage.ts";

export const shipped_failure = "a client certificate must not be accepted as a server";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

test("a certificate is usable for the purposes its EKU lists", () => {
	assert.equal(usableFor(fixture("server-san"), "server"), true);
	assert.equal(usableFor(fixture("client-billing"), "client"), true);
	assert.equal(usableFor(fixture("client-billing"), "server"), true, "an SVID lists both purposes (X509-SVID section 4.4)");
});

test("a certificate is refused for a purpose its EKU does not list", () => {
	assert.equal(
		usableFor(fixture("server-client-eku"), "server"),
		false,
		"a client certificate must not be accepted as a server (RFC 5280 section 4.2.1.12)",
	);
	assert.equal(
		usableFor(fixture("client-server-eku"), "client"),
		false,
		"a server certificate must not be accepted as a client (RFC 5280 section 4.2.1.12)",
	);
});

test("a certificate with no EKU is usable for nothing here", () => {
	assert.equal(
		usableFor(fixture("server-no-eku"), "server"),
		false,
		"this verifier requires the EKU extension, as RFC 5280 section 4.2.1.12 allows and the Baseline Requirements 7.1.2.7.10 demand",
	);
});
