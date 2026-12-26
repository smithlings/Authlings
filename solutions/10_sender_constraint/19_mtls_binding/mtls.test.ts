import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { mtls } from "./mtls.ts";

export const shipped_failure = "the cnf member is x5t#S256";

/** Stand-in for a certificate's DER bytes: the thumbprint is a hash of whatever bytes they are. */
const der = Uint8Array.from({ length: 300 }, (_, index) => (index * 7) % 256);

function encodedDigest(): string {
	const bytes = createHash(mtls.hash)
		.update(mtls.digestOf === "der-certificate" ? der : Buffer.from(der).toString("base64"))
		.digest();
	switch (mtls.encoding) {
		case "hex":
			return bytes.toString("hex");
		case "base64":
			return bytes.toString("base64");
		case "base64url-padded":
			return bytes.toString("base64url").padEnd(Math.ceil(bytes.length / 3) * 4, "=");
		case "base64url":
			return bytes.toString("base64url");
	}
}

test("the cnf member is x5t#S256, the SHA-256 thumbprint", () => {
	assert.equal(
		mtls.confirmationMember,
		"x5t#S256",
		"the cnf member is x5t#S256: x5t is the SHA-1 thumbprint of RFC 7515 and is not this binding (RFC 8705 section 3.1)",
	);
});

test("the member's value is the SHA-256 of the certificate's DER, base64url without padding", () => {
	const expected = createHash("sha256").update(der).digest("base64url");
	assert.equal(encodedDigest(), expected, "hash the DER bytes with SHA-256 and base64url them, trailing = omitted (RFC 8705 section 3.1)");
});

test("the resource server does not validate the client certificate's chain", () => {
	assert.equal(mtls.validateChain, false, "mutual TLS here is proof of possession only: the trust is in the token (RFC 8705 section 6.2)");
});

test("the certificate comes from the TLS layer, or from a header only your own terminator can set", () => {
	assert.equal(
		mtls.certificateWhenAppTerminatesTls,
		"tls-peer-certificate",
		"the resource MUST obtain it from its TLS implementation layer (RFC 8705 section 3)",
	);
	assert.equal(
		mtls.certificateBehindYourTerminator,
		"header-set-by-terminator-client-copy-stripped",
		"certificates are public, so a header the client can set proves nothing; the terminator overwrites it (RFC 8705 section 6.5 leaves the channel to you)",
	);
});

test("a mismatch is a 401 invalid_token", () => {
	assert.deepEqual(
		mtls.mismatchResponse,
		{ status: 401, error: "invalid_token" },
		"RFC 8705 section 3 names both, per RFC 6750 section 3.1",
	);
});

test("when TLS ends at a CDN you do not run, the certificate cannot be trusted and DPoP is the constraint", () => {
	assert.equal(
		mtls.tlsEndsAtCdnYouDoNotRun,
		"dpop",
		"you cannot know the header is the certificate that was checked; a DPoP proof travels inside the request (RFC 8705 section 6.5)",
	);
});
