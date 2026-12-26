// User presence says someone touched the authenticator. User verification
// says the authenticator also checked who: a PIN or a biometric. Whether to
// ask for it is the Relying Party's policy.
//
// Attack: a stolen security key used without its PIN. WebAuthn Level 3
// section 7.2: "If user verification was determined to be required, verify
// that the UV bit of the flags in authData is set. Otherwise, ignore the
// value of the UV flag."
//
//	if (!authData.flags.up) throw new Error("user presence flag is not set");
//
// TODO:
//  1. In verifyAssertion, when expected.userVerification is "required",
//     refuse authenticator data whose UV flag is clear.
//  2. Leave the UV flag alone when it is "preferred".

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
