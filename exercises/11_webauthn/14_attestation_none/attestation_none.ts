// I AM NOT DONE

// Attestation tells the server which authenticator model made a credential.
// A server that does not need that asks for none, and the client may strip
// anything it would otherwise send.
//
// Attack: tracking. WebAuthn Level 3 section 14.4.1: "Attestation
// certificates and attestation key pairs can be used to track users or
// link various online identities of the same user together." Section 5.4.7
// on none: "This is the default". Section 13.4.3: challenges "SHOULD
// therefore be at least 16 bytes long."
//
//	export const challengeBytes = 32;
//
// TODO:
//  1. Set attestation to the value that asks for no attestation statement.

/** The options this relying party sends when it creates a credential. */
export const registrationPolicy = {
	attestation: "direct",
	challengeBytes: 32,
	credentialIdMaxBytes: 1023,
	timeoutMs: 300_000,
} as const;
