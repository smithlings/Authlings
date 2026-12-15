// Test-side helpers for this chapter: they stand in for the browser and
// the authenticator, so each test can build the request it attacks with.
// They are correct on purpose and are not part of any exercise.

import {
	type AuthenticationResponseJSON,
	type Authenticator,
	type AuthenticatorOptions,
	createAuthenticator,
	fromBase64url,
	parseAuthenticatorData,
	toBase64url,
} from "#kit/authenticator.ts";
import type { Bytes } from "#kit/cbor.ts";

export const RP_ID = "example.com";
export const ORIGIN = "https://example.com";
export const ATTACKER_ORIGIN = "https://example.com.attacker.invalid";

const encoder = new TextEncoder();

/** What a Relying Party stores per credential (WebAuthn Level 3 section 7.1, credential record). */
export interface CredentialRecord {
	/** The credential ID, base64url. */
	id: string;
	/** The COSE_Key bytes from the registration. */
	publicKey: Bytes;
	signCount: number;
	/** The account that owns the credential. */
	userId: string;
	backupEligible: boolean;
	backupState: boolean;
}

/** The assertion as the server sees it after the browser's JSON is decoded. */
export interface ReceivedAssertion {
	id: string;
	clientDataJSON: Bytes;
	authenticatorData: Bytes;
	signature: Bytes;
	userHandle: Bytes | undefined;
}

/** A challenge is 32 random bytes made by the server (section 13.4.3 asks for at least 16). */
export function newChallenge(): Bytes {
	return crypto.getRandomValues(new Uint8Array(32));
}

export function userHandleOf(userId: string): Bytes {
	return encoder.encode(userId);
}

export function receive(json: AuthenticationResponseJSON): ReceivedAssertion {
	return {
		id: json.id,
		clientDataJSON: fromBase64url(json.response.clientDataJSON),
		authenticatorData: fromBase64url(json.response.authenticatorData),
		signature: fromBase64url(json.response.signature),
		userHandle: json.response.userHandle === "" ? undefined : fromBase64url(json.response.userHandle),
	};
}

export interface Enrolled {
	authenticator: Authenticator;
	record: CredentialRecord;
}

/** An authenticator that has registered one credential for userId at RP_ID. */
export async function enrol(options: AuthenticatorOptions, userId = "u_8c1f"): Promise<Enrolled> {
	const authenticator = createAuthenticator(options);
	const registration = await authenticator.register({
		rpId: RP_ID,
		origin: ORIGIN,
		challenge: newChallenge(),
		userHandle: userHandleOf(userId),
		userVerified: true,
		attestation: "none",
	});
	const { flags } = parseAuthenticatorData(registration.authenticatorData);
	const record: CredentialRecord = {
		id: toBase64url(registration.credentialId),
		publicKey: registration.publicKey,
		signCount: 0,
		userId,
		backupEligible: flags.be,
		backupState: flags.bs,
	};
	return { authenticator, record };
}

export interface ClientData {
	type: unknown;
	challenge: unknown;
	origin: unknown;
	crossOrigin?: unknown;
	topOrigin?: unknown;
}

/** Parses clientDataJSON with a JSON parser, as section 7.2 step "run an implementation-specific JSON parser" says. */
export function parseClientData(clientDataJSON: Bytes): ClientData {
	const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clientDataJSON));
	if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("clientDataJSON is not a JSON object");
	return value as ClientData;
}
