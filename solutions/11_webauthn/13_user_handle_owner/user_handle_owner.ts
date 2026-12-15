// A discoverable credential returns the userHandle of its account, and the
// server may start from it. The handle is unsigned, so the server must still
// check that the credential that signed belongs to that account.
//
// Attack: sign in with your own credential and write the victim's handle
// into the response. WebAuthn Level 3 section 7.2: "Verify that the user
// account identified by response.userHandle contains a credential record
// whose id equals credential.rawId."
//
//	if (received.userHandle === undefined) throw new Error("userHandle is missing");
//
// TODO:
//  1. In signIn, refuse an assertion whose userHandle is not the userId of
//     the credential record that was found by its id.

import type { Bytes } from "#kit/cbor.ts";
import { type CredentialRecord, ORIGIN, type ReceivedAssertion, RP_ID } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "../fixtures/verify.ts";

/** Returns the account that signed in. */
export async function signIn(received: ReceivedAssertion, challenge: Bytes, credentials: Map<string, CredentialRecord>): Promise<string> {
	const record = credentials.get(received.id);
	if (record === undefined) throw new Error("unknown credential");
	if (received.userHandle === undefined) throw new Error("userHandle is missing");
	await verifyAssertion(received, { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" }, record);
	const claimed = new TextDecoder().decode(received.userHandle);
	if (claimed !== record.userId) throw new Error("userHandle is not the owner of this credential");
	return claimed;
}
