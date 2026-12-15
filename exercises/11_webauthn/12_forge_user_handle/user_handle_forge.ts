// I AM NOT DONE

// The userHandle in an assertion is not signed: the signature covers only
// authenticatorData and the hash of clientDataJSON. A server that decides
// who signed in from userHandle lets the sender choose.
//
// Forge: sign in with your own credential and name someone else. WebAuthn
// Level 3 section 7.2: "verify that sig is a valid signature over the binary
// concatenation of authData and hash." Nothing in that covers userHandle.
//
//	const copy = { ...received, id: otherId };
//
// TODO:
//  1. In forge, return an assertion that still verifies for the attacker's
//     credential but makes signIn return victimId.

import type { Bytes } from "#kit/cbor.ts";
import { type CredentialRecord, ORIGIN, type ReceivedAssertion, RP_ID } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "../fixtures/verify.ts";

/** A sign-in that takes the account from response.userHandle. This is the hole. */
export async function signIn(received: ReceivedAssertion, challenge: Bytes, credentials: Map<string, CredentialRecord>): Promise<string> {
	const record = credentials.get(received.id);
	if (record === undefined || received.userHandle === undefined) throw new Error("unknown credential");
	await verifyAssertion(received, { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" }, record);
	return new TextDecoder().decode(received.userHandle);
}

/** Changes what the attacker sends, without touching anything the authenticator signed. */
export function forge(received: ReceivedAssertion, victimId: string): ReceivedAssertion {
	return { ...received, userHandle: received.userHandle ?? new TextEncoder().encode(victimId) };
}
