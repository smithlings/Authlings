// @simplewebauthn/server (Matthew Miller) checks the clientDataJSON type,
// challenge and origin, the rpIdHash, UP, UV, the flags' BE and BS rules,
// the signature and the counter. With advancedFIDOConfig it stops checking
// UP. It does not know your users: the credential you hand it, the owner
// of that credential, the single use of a challenge and a change of BE are
// yours.
//
// Attack: sign-in with no touch, no PIN, someone else's userHandle, a
// replayed assertion, or a credential that now claims to be multi-device.
// WebAuthn Level 3 section 7.2: "Verify that the UP bit of the flags in
// authData is set."
//
//	verifyAuthenticationResponse({ response, expectedChallenge, expectedOrigin, expectedRPID, credential });
//
// TODO:
//  1. Drop advancedFIDOConfig and pass requireUserVerification: true.
//  2. Refuse a userHandle that is not the userId of the credential.
//  3. Forget the challenge as soon as it is read.
//  4. Refuse a credentialDeviceType that disagrees with backupEligible.

import { type AuthenticationResponseJSON, verifyAuthenticationResponse } from "@simplewebauthn/server";
import type { Bytes } from "#kit/cbor.ts";

export interface StoredCredential {
	id: string;
	publicKey: Bytes;
	counter: number;
	userId: string;
	backupEligible: boolean;
}

export interface Sessions {
	/** The base64url challenge issued for this session, if one is pending. */
	challenge(sessionId: string): string | undefined;
	forget(sessionId: string): void;
}

export interface Config {
	origin: string;
	rpId: string;
}

/** Returns the userId that signed in. */
export async function signIn(
	sessionId: string,
	response: AuthenticationResponseJSON,
	config: Config,
	credentials: Map<string, StoredCredential>,
	sessions: Sessions,
): Promise<string> {
	const expectedChallenge = sessions.challenge(sessionId);
	if (expectedChallenge === undefined) throw new Error("no sign-in is pending");
	sessions.forget(sessionId);
	const stored = credentials.get(response.id);
	if (stored === undefined) throw new Error("unknown credential");
	const result = await verifyAuthenticationResponse({
		response,
		expectedChallenge,
		expectedOrigin: config.origin,
		expectedRPID: config.rpId,
		credential: { id: stored.id, publicKey: stored.publicKey, counter: stored.counter },
		requireUserVerification: true,
	});
	if (!result.verified) throw new Error("the assertion did not verify");
	const handle = response.response.userHandle;
	if (handle === undefined || Buffer.from(handle, "base64url").toString("utf8") !== stored.userId)
		throw new Error("userHandle is not the owner of this credential");
	if ((result.authenticationInfo.credentialDeviceType === "multiDevice") !== stored.backupEligible)
		throw new Error("backup eligibility changed");
	stored.counter = result.authenticationInfo.newCounter;
	return stored.userId;
}
