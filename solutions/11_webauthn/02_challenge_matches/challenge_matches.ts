// The challenge in the response must be the one this server issued and
// stored for this sign-in. A server that takes the challenge from the
// response has nothing to compare it with.
//
// Attack: replay of a captured assertion. WebAuthn Level 3 section 13.4.3:
// the challenge in the response "MUST match what was generated" and
// "Tolerating a mismatch will compromise the security of the protocol."
// Section 7.2: "Verify that the value of C.challenge equals the base64url
// encoding of pkOptions.challenge."
//
//	if (clientData.origin !== expected.origin) throw new Error("origin is not expected");
//
// TODO:
//  1. In verifyAssertion, refuse a challenge that is not the base64url of
//     expected.challenge.

import { concat, parseAuthenticatorData, sha256, toBase64url, verifyCoseSignature } from "#kit/authenticator.ts";
import type { Bytes } from "#kit/cbor.ts";
import { type CredentialRecord, parseClientData, type ReceivedAssertion } from "../fixtures/ceremony.ts";

export interface Expected {
	challenge: Bytes;
	origin: string;
	rpId: string;
	userVerification: "required" | "preferred";
}

/** Throws unless the assertion is valid for this ceremony and this credential record. */
export async function verifyAssertion(received: ReceivedAssertion, expected: Expected, record: CredentialRecord): Promise<void> {
	const clientData = parseClientData(received.clientDataJSON);
	if (clientData.type !== "webauthn.get") throw new Error("clientData.type is not webauthn.get");
	if (clientData.challenge !== toBase64url(expected.challenge)) throw new Error("challenge is not the one issued");
	if (clientData.origin !== expected.origin) throw new Error("origin is not expected");
	const authData = parseAuthenticatorData(received.authenticatorData);
	if (toBase64url(authData.rpIdHash) !== toBase64url(await sha256(new TextEncoder().encode(expected.rpId))))
		throw new Error("rpIdHash is not the hash of the RP ID");
	if (!authData.flags.up) throw new Error("user presence flag is not set");
	if (expected.userVerification === "required" && !authData.flags.uv) throw new Error("user verification flag is not set");
	if (authData.flags.bs && !authData.flags.be) throw new Error("backup state is set without backup eligibility");
	if (authData.flags.be !== record.backupEligible) throw new Error("backup eligibility changed");
	const signed = concat(received.authenticatorData, await sha256(received.clientDataJSON));
	if (!(await verifyCoseSignature(record.publicKey, signed, received.signature))) throw new Error("signature does not verify");
}
