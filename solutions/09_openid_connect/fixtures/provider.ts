// An in-process OpenID Provider for the 09_openid_connect tests. It speaks
// the authorization code flow with PKCE, signs ID tokens with ES256 and
// publishes its key. A user chooses their own email at sign-in, as in a
// multi-tenant provider where the email is not verified. Not for production.

import { createHash, type webcrypto } from "node:crypto";
import { type Json, seconds, signJwt } from "./jws.ts";

export type Handler = (request: Request) => Promise<Response>;

export const issuer = "https://id.example.com";

export interface ProviderOptions {
	now: () => number;
	keys: webcrypto.CryptoKeyPair;
	/** Changes the ID token claims before they are signed, to send what an attacker or a faulty provider would. */
	mutate?: (claims: Json) => Json;
}

interface User {
	sub: string;
	email: string;
}

interface IssuedCode {
	user: User;
	clientId: string;
	nonce: string | null;
	challenge: string | null;
}

export function createProvider(options: ProviderOptions): Handler {
	const users = new Map<string, User>();
	const codes = new Map<string, IssuedCode>();

	return async (request) => {
		const url = new URL(request.url);

		if (url.pathname === "/.well-known/openid-configuration") {
			return Response.json({
				issuer,
				authorization_endpoint: `${issuer}/authorize`,
				token_endpoint: `${issuer}/token`,
				jwks_uri: `${issuer}/jwks`,
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["ES256"],
				authorization_response_iss_parameter_supported: true,
				code_challenge_methods_supported: ["S256"],
			});
		}

		if (url.pathname === "/jwks") {
			const jwk = await crypto.subtle.exportKey("jwk", options.keys.publicKey);
			return Response.json({ keys: [{ ...jwk, kid: "op-key-1", use: "sig", alg: "ES256" }] });
		}

		if (url.pathname === "/signin") {
			const id = `op-session-${users.size + 1}`;
			users.set(id, { sub: url.searchParams.get("sub") ?? "", email: url.searchParams.get("email") ?? "" });
			return new Response("signed in", { headers: { "set-cookie": `__Host-op_session=${id}; Path=/; Secure; HttpOnly; SameSite=Lax` } });
		}

		if (url.pathname === "/authorize") {
			const user = users.get(/__Host-op_session=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1] ?? "");
			const challenge = url.searchParams.get("code_challenge");
			if (user === undefined || challenge === null) return new Response("refused", { status: 400 });
			const code = `code-${codes.size + 1}`;
			codes.set(code, { user, clientId: url.searchParams.get("client_id") ?? "", nonce: url.searchParams.get("nonce"), challenge });
			const back = new URL(url.searchParams.get("redirect_uri") ?? "");
			back.searchParams.set("code", code);
			back.searchParams.set("state", url.searchParams.get("state") ?? "");
			back.searchParams.set("iss", issuer);
			return new Response(null, { status: 302, headers: { location: back.href } });
		}

		if (url.pathname === "/token") {
			const form = new URLSearchParams(await request.text());
			const issued = codes.get(form.get("code") ?? "");
			const verifier = form.get("code_verifier");
			const fits = verifier !== null && createHash("sha256").update(verifier).digest("base64url") === issued?.challenge;
			if (issued === undefined || !fits) return Response.json({ error: "invalid_grant" }, { status: 400 });
			codes.delete(form.get("code") ?? "");
			const iat = seconds(options.now());
			const claims: Json = {
				iss: issuer,
				sub: issued.user.sub,
				aud: issued.clientId,
				exp: iat + 300,
				iat,
				...(issued.nonce === null ? {} : { nonce: issued.nonce }),
				email: issued.user.email,
			};
			const idToken = await signJwt(
				{ alg: "ES256", typ: "JWT", kid: "op-key-1" },
				options.mutate?.(claims) ?? claims,
				options.keys.privateKey,
			);
			return Response.json({ access_token: "at-1", token_type: "Bearer", id_token: idToken });
		}

		return new Response("not found", { status: 404 });
	};
}
