import assert from "node:assert/strict";
import { test } from "node:test";
import * as glacier from "./aws_glacier_example.ts";
import { credentialScope, sha256Hex, signature, signingKey, stringToSign } from "./signing_key.ts";

export const shipped_failure = "the signature must match the AWS Glacier documentation example";

const scope = { date: "20120525", region: glacier.region, service: glacier.service };

test("the signature matches the AWS Glacier documentation example", () => {
	const toSign = stringToSign(glacier.amzDate, credentialScope(scope), glacier.canonicalRequest);
	assert.equal(toSign, glacier.stringToSign, "the string to sign is the documented one");
	assert.equal(
		signature(signingKey(glacier.secretAccessKey, scope), toSign),
		glacier.signature,
		"the signature must match the AWS Glacier documentation example: the key is derived through date, region, service and aws4_request",
	);
});

test("a signing key is bound to its service and region", () => {
	const key = signingKey(glacier.secretAccessKey, scope);
	assert.notDeepEqual(key, signingKey(glacier.secretAccessKey, { ...scope, service: "s3" }), "a key for glacier must not sign for s3");
	assert.notDeepEqual(
		key,
		signingKey(glacier.secretAccessKey, { ...scope, region: "eu-west-1" }),
		"a key for us-east-1 must not sign for eu-west-1",
	);
});

test("regression check: a signing key is bound to its day", () => {
	const key = signingKey(glacier.secretAccessKey, scope);
	assert.notDeepEqual(
		key,
		signingKey(glacier.secretAccessKey, { ...scope, date: "20120526" }),
		"yesterday's key must not sign today's request",
	);
});

test("regression check: the documented canonical request hashes to the documented value", () => {
	assert.equal(
		sha256Hex(glacier.canonicalRequest),
		glacier.canonicalRequestHash,
		"the hash of the canonical request is the last line of the string to sign",
	);
});
