import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { parseSignature, parseSignatureInput } from "../message_signatures/http_signature.ts";
import { b25, b26, testKeyEd25519PublicPem, testRequest, testSharedSecret, type Vector } from "./rfc9421_vectors.ts";
import { signatureBase } from "./signature_base.ts";

export const shipped_failure = "the signature base must end with the @signature-params line";

function requestFor(vector: Vector): Request {
	return new Request(testRequest.url, {
		method: testRequest.method,
		headers: { ...testRequest.headers, "signature-input": vector.signatureInput, signature: vector.signature },
		body: testRequest.body,
	});
}

function baseOf(vector: Vector): string | undefined {
	const request = requestFor(vector);
	const input = parseSignatureInput(request.headers.get("signature-input"));
	assert.ok(input, `the Signature-Input of ${vector.section} must parse`);
	return signatureBase(request, input);
}

test("the signature base ends with the @signature-params line", () => {
	assert.equal(
		baseOf(b25),
		b25.signatureBase,
		"the signature base must end with the @signature-params line, with the parameters as sent (RFC 9421 section 2.3, B.2.5)",
	);
	assert.equal(baseOf(b26), b26.signatureBase, "the same holds for six covered components (RFC 9421 B.2.6)");
});

test("the HMAC over the signature base matches RFC 9421 B.2.5", async () => {
	const key = await crypto.subtle.importKey("raw", Buffer.from(testSharedSecret, "base64"), { name: "HMAC", hash: "SHA-256" }, false, [
		"sign",
	]);
	const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(baseOf(b25) ?? ""));
	const expected = parseSignature(b25.signature, "sig-b25");
	assert.deepEqual(new Uint8Array(mac), expected, "the HMAC over the signature base must match RFC 9421 B.2.5");
});

test("the Ed25519 signature of RFC 9421 B.2.6 verifies over the signature base", async () => {
	const key = await crypto.subtle.importKey("spki", Buffer.from(testKeyEd25519PublicPem.split("\n")[1] ?? "", "base64"), "Ed25519", false, [
		"verify",
	]);
	const signature = parseSignature(b26.signature, "sig-b26") ?? new Uint8Array();
	const valid = await crypto.subtle.verify("Ed25519", key, signature, new TextEncoder().encode(baseOf(b26) ?? ""));
	assert.equal(valid, true, "the Ed25519 signature of RFC 9421 B.2.6 must verify over the signature base");
});

test("regression check: a component the message does not carry gives no signature base", () => {
	const request = new Request("https://example.com/foo", { method: "GET" });
	const input = parseSignatureInput('sig1=("x-request-id");created=1618884473');
	assert.ok(input);
	assert.equal(signatureBase(request, input), undefined, "a covered header the message lacks is an error (RFC 9421 section 2.5)");
});
