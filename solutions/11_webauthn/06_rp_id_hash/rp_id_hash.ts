// authenticatorData starts with the SHA-256 of the RP ID the credential is
// scoped to. The server compares it with the hash of its own RP ID.
//
// Attack: an authenticator that signs for another RP ID, or a credential
// made for a different site. WebAuthn Level 3 section 7.2: "Verify that the
// rpIdHash in authData is the SHA-256 hash of the RP ID expected by the
// Relying Party."
//
//	if (!authData.flags.up) throw new Error("user presence flag is not set");
//
// TODO:
//  1. In verifyAssertion, refuse authenticator data whose rpIdHash is not
//     the SHA-256 of expected.rpId (as base64url, like the challenge).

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
