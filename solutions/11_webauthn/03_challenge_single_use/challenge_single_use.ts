// A challenge belongs to one sign-in. The server stores it when it issues
// it and drops it when the ceremony is over, so a captured assertion cannot
// be played again.
//
// Attack: replay of an assertion captured from a log, a proxy or a browser
// extension. WebAuthn Level 3 section 13.4.3: "the Relying Party SHOULD store
// the challenge temporarily until the operation is complete."
//
//	pending.set(sessionId, challenge);
//
// TODO:
//  1. In consume, remove the challenge from the store when it is read, so a
//     second sign-in on the same session finds none.

import type { Bytes } from "#kit/cbor.ts";
import type { CredentialRecord, ReceivedAssertion } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "../fixtures/verify.ts";

export interface ChallengeStore {
	issue(sessionId: string): Bytes;
	/** The challenge issued for this session, or undefined when none is pending. */
	consume(sessionId: string): Bytes | undefined;
}

export function createChallengeStore(): ChallengeStore {
	const pending = new Map<string, Bytes>();
	return {
		issue(sessionId) {
			const challenge = crypto.getRandomValues(new Uint8Array(32));
			pending.set(sessionId, challenge);
			return challenge;
		},
		consume(sessionId) {
			const challenge = pending.get(sessionId);
			pending.delete(sessionId);
			return challenge;
		},
	};
}

export interface SignInContext {
	store: ChallengeStore;
	record: CredentialRecord;
	origin: string;
	rpId: string;
}

export async function signIn(sessionId: string, received: ReceivedAssertion, context: SignInContext): Promise<void> {
	const challenge = context.store.consume(sessionId);
	if (challenge === undefined) throw new Error("no sign-in is pending for this session");
	await verifyAssertion(received, { challenge, origin: context.origin, rpId: context.rpId, userVerification: "required" }, context.record);
}
