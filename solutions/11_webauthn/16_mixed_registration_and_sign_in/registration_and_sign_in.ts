// A relying party in one handler: it registers a passkey and signs the
// user in, and its checks come from this chapter and from 05. Three spots
// are broken.
//
// Attack: a registration written on a look-alike origin, a sign-in whose
// userHandle names another account, and a session cookie that a script can
// read. WebAuthn Level 3 sections 13.4.9 and 7.2; NIST SP 800-63B-4 section
// 5.1.1: session cookies "SHOULD be tagged as inaccessible via JavaScript
// (i.e., HttpOnly)".
//
//	if (clientData.type !== "webauthn.create") throw new Refusal("not a registration");
//
// TODO:
//  1. In finishRegistration, accept only the exact origin.
//  2. In finishSignIn, refuse a userHandle that is not the credential's owner.
//  3. In sessionCookie, make the cookie HttpOnly.

import {
	type AuthenticationResponseJSON,
	fromBase64url,
	importCoseKey,
	parseAttestationObject,
	parseAuthenticatorData,
	type RegistrationResponseJSON,
	sha256,
	toBase64url,
} from "#kit/authenticator.ts";
import type { Bytes } from "#kit/cbor.ts";
import { type CredentialRecord, ORIGIN, parseClientData, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "../fixtures/verify.ts";

class Refusal extends Error {}

interface Pending {
	challenge: Bytes;
	kind: "register" | "login";
	account?: { id: string; name: string };
}

function sessionCookie(name: string, value: string): string {
	return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax`;
}

function cookieValue(request: Request, name: string): string | undefined {
	for (const part of (request.headers.get("cookie") ?? "").split("; ")) {
		if (part.startsWith(`${name}=`)) return part.slice(name.length + 1);
	}
	return undefined;
}

export function createApp(): (request: Request) => Promise<Response> {
	const accounts = new Map<string, { id: string; name: string }>();
	const credentials = new Map<string, CredentialRecord>();
	const pending = new Map<string, Pending>();
	const sessions = new Map<string, string>();

	function begin(kind: Pending["kind"], account?: { id: string; name: string }): { ceremony: string; challenge: Bytes } {
		const challenge = crypto.getRandomValues(new Uint8Array(32));
		const ceremony = toBase64url(crypto.getRandomValues(new Uint8Array(16)));
		pending.set(ceremony, { challenge, kind, ...(account === undefined ? {} : { account }) });
		return { ceremony, challenge };
	}

	/** A ceremony is read once: the entry is gone whether the attempt passes or not. */
	function take(request: Request, kind: Pending["kind"]): Pending {
		const id = cookieValue(request, "__Host-ceremony");
		const found = id === undefined ? undefined : pending.get(id);
		if (id !== undefined) pending.delete(id);
		if (found === undefined || found.kind !== kind) throw new Refusal("no such ceremony");
		return found;
	}

	async function finishRegistration(request: Request): Promise<Response> {
		const ceremony = take(request, "register");
		const body = (await request.json()) as { response: RegistrationResponseJSON };
		const clientDataJSON = fromBase64url(body.response.response.clientDataJSON);
		const clientData = parseClientData(clientDataJSON);
		if (clientData.type !== "webauthn.create") throw new Refusal("not a registration");
		if (clientData.challenge !== toBase64url(ceremony.challenge)) throw new Refusal("challenge");
		if (clientData.origin !== ORIGIN) throw new Refusal("origin");
		const attestation = parseAttestationObject(fromBase64url(body.response.response.attestationObject), 4096);
		if (attestation.fmt !== "none" || attestation.attStmt.size !== 0) throw new Refusal("attestation");
		const authData = parseAuthenticatorData(attestation.authData);
		if (toBase64url(authData.rpIdHash) !== toBase64url(await sha256(new TextEncoder().encode(RP_ID)))) throw new Refusal("rpIdHash");
		if (!authData.flags.up || !authData.flags.uv) throw new Refusal("user presence and verification");
		const credential = authData.attestedCredentialData;
		if (credential === undefined || ceremony.account === undefined) throw new Refusal("no credential");
		await importCoseKey(credential.publicKey);
		const id = toBase64url(credential.credentialId);
		if (credentials.has(id)) throw new Refusal("credential ID already registered");
		accounts.set(ceremony.account.id, ceremony.account);
		credentials.set(id, {
			id,
			publicKey: credential.publicKey,
			signCount: authData.signCount,
			userId: ceremony.account.id,
			backupEligible: authData.flags.be,
			backupState: authData.flags.bs,
		});
		return new Response(null, { status: 204 });
	}

	async function finishSignIn(request: Request): Promise<Response> {
		const ceremony = take(request, "login");
		const body = (await request.json()) as { response: AuthenticationResponseJSON };
		const received = receive(body.response);
		const record = credentials.get(received.id);
		if (record === undefined || received.userHandle === undefined) throw new Refusal("unknown credential");
		await verifyAssertion(received, { challenge: ceremony.challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" }, record);
		const userId = new TextDecoder().decode(received.userHandle);
		if (userId !== record.userId) throw new Refusal("userHandle is not the owner of this credential");
		const session = toBase64url(crypto.getRandomValues(new Uint8Array(32)));
		sessions.set(session, userId);
		return new Response(null, { status: 204, headers: { "set-cookie": sessionCookie("__Host-session", session) } });
	}

	return async (request) => {
		const url = new URL(request.url);
		try {
			if (request.method === "POST" && url.pathname === "/register/options") {
				const { name } = (await request.json()) as { name: string };
				const account = { id: `u_${toBase64url(crypto.getRandomValues(new Uint8Array(6)))}`, name };
				const { ceremony, challenge } = begin("register", account);
				return Response.json(
					{ challenge: toBase64url(challenge), userId: account.id },
					{ headers: { "set-cookie": sessionCookie("__Host-ceremony", ceremony) } },
				);
			}
			if (request.method === "POST" && url.pathname === "/register/finish") return await finishRegistration(request);
			if (request.method === "POST" && url.pathname === "/login/options") {
				const { ceremony, challenge } = begin("login");
				return Response.json(
					{ challenge: toBase64url(challenge) },
					{ headers: { "set-cookie": sessionCookie("__Host-ceremony", ceremony) } },
				);
			}
			if (request.method === "POST" && url.pathname === "/login/finish") return await finishSignIn(request);
			if (request.method === "GET" && url.pathname === "/me") {
				const session = cookieValue(request, "__Host-session");
				const userId = session === undefined ? undefined : sessions.get(session);
				const account = userId === undefined ? undefined : accounts.get(userId);
				return account === undefined ? new Response(null, { status: 401 }) : new Response(account.name);
			}
			return new Response(null, { status: 404 });
		} catch (error) {
			if (error instanceof Refusal) return new Response(error.message, { status: 400 });
			return new Response(null, { status: 400 });
		}
	};
}
