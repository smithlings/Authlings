// BE says the credential may be backed up and synced; BS says it is backed
// up now. BE is fixed at registration, and BS cannot be set without BE.
//
// Attack: a single-device credential that starts reporting itself as
// multi-device, or flags that no authenticator produces. WebAuthn Level 3
// section 7.2: "If credentialRecord.backupEligible is not set, verify that
// currentBe is not set." and "If the BE bit of the flags in authData is not
// set, verify that the BS bit is not set."
//
//	if (!authData.flags.up) throw new Error("user presence flag is not set");
//
// TODO:
//  1. In verifyAssertion, refuse BS set while BE is clear.
//  2. Refuse a BE flag that differs from record.backupEligible.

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
