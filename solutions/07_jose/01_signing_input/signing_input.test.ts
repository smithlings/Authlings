import assert from "node:assert/strict";
import { test } from "node:test";
import { macHs256, signingInput } from "./signing_input.ts";

export const shipped_failure = "the signing input is the received segments";

// RFC 7515 Appendix A.1, copied verbatim (https://www.rfc-editor.org/rfc/rfc7515#appendix-A.1).
// The header and payload contain CRLF and a leading space, so any
// re-serialization changes their bytes.
const token =
	"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" +
	"." +
	"eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
	"." +
	"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const jwk = { kty: "oct", k: "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow" };
const signingInputOctets = [
	101, 121, 74, 48, 101, 88, 65, 105, 79, 105, 74, 75, 86, 49, 81, 105, 76, 65, 48, 75, 73, 67, 74, 104, 98, 71, 99, 105, 79, 105, 74, 73,
	85, 122, 73, 49, 78, 105, 74, 57, 46, 101, 121, 74, 112, 99, 51, 77, 105, 79, 105, 74, 113, 98, 50, 85, 105, 76, 65, 48, 75, 73, 67, 74,
	108, 101, 72, 65, 105, 79, 106, 69, 122, 77, 68, 65, 52, 77, 84, 107, 122, 79, 68, 65, 115, 68, 81, 111, 103, 73, 109, 104, 48, 100, 72,
	65, 54, 76, 121, 57, 108, 101, 71, 70, 116, 99, 71, 120, 108, 76, 109, 78, 118, 98, 83, 57, 112, 99, 49, 57, 121, 98, 50, 57, 48, 73, 106,
	112, 48, 99, 110, 86, 108, 102, 81,
];
const signatureOctets = [
	116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132,
	141, 121,
];

test("the signing input is the encoded header, a period and the encoded payload, as received", () => {
	assert.deepEqual(
		[...signingInput(token)],
		signingInputOctets,
		"the signing input is the received segments, byte for byte, never re-serialized JSON (RFC 7515 Appendix A.1, RFC 7518 section 3.2)",
	);
});

test("HMAC-SHA-256 over the signing input gives the signature of RFC 7515 Appendix A.1", async () => {
	const key = await crypto.subtle.importKey("jwk", jwk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	assert.deepEqual(
		[...(await macHs256(token, key))],
		signatureOctets,
		"the MAC of the received signing input must equal the A.1 signature",
	);
});
