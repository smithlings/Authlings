import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { test } from "node:test";
import { ACCESS_ACCEPT, ACCESS_REJECT, acceptResponse, MESSAGE_AUTHENTICATOR } from "./radius_message_authenticator.ts";

export const shipped_failure = "a response without Message-Authenticator must be discarded";

const secret = Buffer.from("example-shared-secret");
const requestAuthenticator = randomBytes(16);
const identifier = 7;

function packetOf(code: number, authenticator: Buffer, attrs: Buffer): Buffer {
	const header = Buffer.alloc(4);
	header.writeUInt8(code, 0);
	header.writeUInt8(identifier, 1);
	header.writeUInt16BE(20 + attrs.length, 2);
	return Buffer.concat([header, authenticator, attrs]);
}

// A server's response (RFC 2865 section 3). The Message-Authenticator is computed first, with the request
// authenticator in the authenticator field, and the Response Authenticator after it (RFC 2869 section 5.14).
function respond(code: number, withMessageAuthenticator: boolean): Buffer {
	const text = Buffer.concat([Buffer.from([18, 17]), Buffer.from("Example Network")]); // Reply-Message
	let attrs = text;
	if (withMessageAuthenticator) {
		const zero = Buffer.concat([Buffer.from([MESSAGE_AUTHENTICATOR, 18]), Buffer.alloc(16)]);
		const mac = createHmac("md5", secret)
			.update(packetOf(code, requestAuthenticator, Buffer.concat([text, zero])))
			.digest();
		attrs = Buffer.concat([text, Buffer.from([MESSAGE_AUTHENTICATOR, 18]), mac]);
	}
	const responseAuthenticator = createHash("md5")
		.update(packetOf(code, requestAuthenticator, attrs))
		.update(secret)
		.digest();
	return packetOf(code, responseAuthenticator, attrs);
}

test("regression check: a response with a valid Message-Authenticator is accepted", () => {
	assert.equal(acceptResponse(secret, requestAuthenticator, identifier, respond(ACCESS_ACCEPT, true)), ACCESS_ACCEPT);
});

test("regression check: a changed Message-Authenticator is discarded", () => {
	const packet = respond(ACCESS_ACCEPT, true);
	packet.writeUInt8(packet.readUInt8(packet.length - 1) ^ 1, packet.length - 1);
	assert.equal(acceptResponse(secret, requestAuthenticator, identifier, packet), null);
});

test("an Access-Accept with a valid Response Authenticator and no Message-Authenticator is discarded", () => {
	// Stands in for the Blast-RADIUS collision: the attacker's packet carries a
	// Response Authenticator that checks out, computed here with the secret.
	const forged = respond(ACCESS_ACCEPT, false);
	assert.equal(
		acceptResponse(secret, requestAuthenticator, identifier, forged),
		null,
		"a response without Message-Authenticator must be discarded (draft-ietf-radext-deprecating-radius section 4.6, CVE-2024-3596)",
	);
});

test("an Access-Reject without a Message-Authenticator is discarded too", () => {
	assert.equal(
		acceptResponse(secret, requestAuthenticator, identifier, respond(ACCESS_REJECT, false)),
		null,
		"the rule covers every response to an Access-Request",
	);
});
