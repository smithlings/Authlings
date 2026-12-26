import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { toBase64url } from "#kit/authenticator.ts";
import { ATTACKER_ORIGIN, enrol, newChallenge, ORIGIN, RP_ID } from "../fixtures/ceremony.ts";
import { type Sessions, type StoredCredential, signIn } from "./real_simplewebauthn.ts";

export const shipped_failure = "a sign-in with no user presence must be refused";

const config = { origin: ORIGIN, rpId: RP_ID };
const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;

function memorySessions(): Sessions & { issue(id: string, challenge: Uint8Array): void } {
	const pending = new Map<string, string>();
	return {
		issue: (id, challenge) => {
			pending.set(id, toBase64url(challenge));
		},
		challenge: (id) => pending.get(id),
		forget: (id) => {
			pending.delete(id);
		},
	};
}

async function world(kind: "synced" | "device-bound" = "device-bound") {
	const mine = await enrol({ algorithm: "ES256", kind }, "u_alice");
	const other = await enrol({ algorithm: "ES256", kind: "synced" }, "u_mallory");
	const store = (e: typeof mine): StoredCredential => ({
		id: e.record.id,
		publicKey: e.record.publicKey,
		counter: 0,
		userId: e.record.userId,
		backupEligible: e.record.backupEligible,
	});
	const credentials = new Map([mine, other].map((e) => [e.record.id, store(e)]));
	const sessions = memorySessions();
	const challenge = newChallenge();
	sessions.issue("s1", challenge);
	return { mine, other, credentials, sessions, challenge };
}

type Options = {
	origin?: string;
	userVerified?: boolean;
	userPresent?: boolean;
	tamper?: { type?: string; flags?: number; rpIdHashOf?: string };
};

async function attempt(w: Awaited<ReturnType<typeof world>>, options: Options = {}, from = w.mine): Promise<AuthenticationResponseJSON> {
	const input = { rpId: RP_ID, origin: ORIGIN, challenge: w.challenge, userVerified: true, ...options };
	return (await from.authenticator.authenticate({ ...input, ...(options.tamper === undefined ? {} : { tamper: options.tamper }) })).json;
}

test("a sign-in with no user presence must be refused", async () => {
	const w = await world();
	const response = await attempt(w, { userPresent: false });
	await assert.rejects(
		signIn("s1", response, config, w.credentials, w.sessions),
		"a sign-in with no user presence must be refused: advancedFIDOConfig makes the library skip the UP check (WebAuthn Level 3 section 7.2)",
	);
});

test("a sign-in with no user verification must be refused", async () => {
	const w = await world();
	const response = await attempt(w, { userVerified: false });
	await assert.rejects(
		signIn("s1", response, config, w.credentials, w.sessions),
		"this site requires user verification: pass requireUserVerification (section 7.2)",
	);
});

test("a userHandle that is not the credential's owner must be refused", async () => {
	const w = await world();
	const response = await attempt(w, {}, w.other);
	const swapped = { ...response, response: { ...response.response, userHandle: toBase64url(new TextEncoder().encode("u_alice")) } };
	await assert.rejects(
		signIn("s1", swapped, config, w.credentials, w.sessions),
		"a userHandle that is not the credential's owner must be refused: the library never reads it (section 7.2)",
	);
});

test("a replayed assertion is refused: the challenge is forgotten when it is read", async () => {
	const w = await world("synced");
	const response = await attempt(w);
	assert.equal(await signIn("s1", response, config, w.credentials, w.sessions), "u_alice");
	await assert.rejects(signIn("s1", response, config, w.credentials, w.sessions), "a challenge must be used once (section 13.4.3)");
});

test("a failed attempt also uses the challenge up", async () => {
	const w = await world("synced");
	await assert.rejects(signIn("s1", await attempt(w, { userVerified: false }), config, w.credentials, w.sessions));
	assert.equal(w.sessions.challenge("s1"), undefined, "the challenge must be gone after any attempt");
});

test("a credential registered as single-device that reports BE must be refused", async () => {
	const w = await world("device-bound");
	const response = await attempt(w, { tamper: { flags: UP | UV | BE } });
	await assert.rejects(
		signIn("s1", response, config, w.credentials, w.sessions),
		"backup eligibility must not change after registration: the library reports it and compares nothing (sections 6.1.3 and 7.2)",
	);
});

test("the library refuses a wrong origin, a wrong RP ID hash, a wrong type and a wrong challenge by itself", async () => {
	for (const options of [
		{ origin: ATTACKER_ORIGIN },
		{ origin: `${ORIGIN}:8443` },
		{ tamper: { rpIdHashOf: "example.org" } },
		{ tamper: { type: "webauthn.create" } },
	]) {
		const w = await world();
		await assert.rejects(signIn("s1", await attempt(w, options), config, w.credentials, w.sessions), JSON.stringify(options));
	}
	const w = await world();
	await assert.rejects(
		signIn("s1", await attempt({ ...w, challenge: newChallenge() }), config, w.credentials, w.sessions),
		"a challenge that was not issued",
	);
});

test("the library refuses BS without BE, a changed signature, and a repeated counter", async () => {
	const w = await world("device-bound");
	await assert.rejects(
		signIn("s1", await attempt(w, { tamper: { flags: UP | UV | BS } }), config, w.credentials, w.sessions),
		"BS without BE",
	);
	const w2 = await world("device-bound");
	const response = await attempt(w2);
	const broken = { ...response, response: { ...response.response, signature: toBase64url(new Uint8Array(70)) } };
	await assert.rejects(signIn("s1", broken, config, w2.credentials, w2.sessions), "a signature that does not verify");
	const w3 = await world("device-bound");
	const copy = w3.mine.authenticator.clone();
	assert.equal(await signIn("s1", await attempt(w3), config, w3.credentials, w3.sessions), "u_alice");
	w3.sessions.issue("s1", w3.challenge);
	await assert.rejects(
		signIn(
			"s1",
			(await copy.authenticate({ rpId: RP_ID, origin: ORIGIN, challenge: w3.challenge, userVerified: true })).json,
			config,
			w3.credentials,
			w3.sessions,
		),
		"a clone that repeats a counter",
	);
});

test("a genuine sign-in works for synced and device-bound credentials", async () => {
	for (const kind of ["synced", "device-bound"] as const) {
		const w = await world(kind);
		assert.equal(await signIn("s1", await attempt(w), config, w.credentials, w.sessions), "u_alice", kind);
	}
});
