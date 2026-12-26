// I AM NOT DONE

// The authenticator signs authenticatorData followed by the SHA-256 of
// clientDataJSON, taken over the bytes the client sent. Parsing the JSON
// and writing it out again produces other bytes.
//
// Hole: a signature checked over text the authenticator never signed. The
// spec says to be "tolerant of unknown keys and of any reordering of the
// keys" (WebAuthn Level 3 section 5.8.1). Section 7.2: "Let hash be the
// result of computing a hash over the cData using SHA-256." and "verify that
// sig is a valid signature over the binary concatenation of authData and
// hash."
//
//	const joined = concat(first, second);
//
// TODO:
//  1. In signedBytes, hash clientDataJSON as received, with no parsing.

import { concat, sha256, verifyCoseSignature } from "#kit/authenticator.ts";

/** The bytes a WebAuthn assertion signature covers. */
export async function signedUint8Array(authenticatorData: Uint8Array, clientDataJSON: Uint8Array): Promise<Uint8Array> {
	const hash = await sha256(new TextEncoder().encode(JSON.stringify(JSON.parse(new TextDecoder().decode(clientDataJSON)))));
	return concat(authenticatorData, hash);
}

export interface Signed {
	authenticatorData: Uint8Array;
	clientDataJSON: Uint8Array;
	signature: Uint8Array;
}

export async function verifySignature(publicKey: Uint8Array, received: Signed): Promise<boolean> {
	return verifyCoseSignature(publicKey, await signedUint8Array(received.authenticatorData, received.clientDataJSON), received.signature);
}
