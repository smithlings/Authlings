// Test-side helpers for this chapter: they sign access tokens and DPoP proofs
// with WebCrypto so each test can build the request it attacks with. They are
// correct on purpose and are not part of any exercise.

import type { webcrypto } from "node:crypto";
import { es256KeyPair } from "#kit/keys.ts";

export const ORIGIN = "https://api.example.com";
export const ISSUER = "https://auth.example.com";
export const AUDIENCE = "https://api.example.com";
// 2027-01-15T08:00:00Z, a whole second.
export const T0 = 1_800_000_000_000;
export const T0_SECONDS = T0 / 1000;

export type Json = Record<string, unknown>;

export function b64u(data: string | Uint8Array | ArrayBuffer): string {
	const bytes = typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data);
	return Buffer.from(bytes).toString("base64url");
}

export function decodeSegment(segment: string): Json {
	return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
}

export async function sha256(text: string): Promise<string> {
	return b64u(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

/** A compact JWS over the given header and payload, signed ES256 (or RS256 with an RSA key). */
export async function signJws(privateKey: CryptoKey, header: Json, payload: Json | string): Promise<string> {
	const body = typeof payload === "string" ? payload : JSON.stringify(payload);
	const input = `${b64u(JSON.stringify(header))}.${b64u(body)}`;
	const params = privateKey.algorithm.name === "ECDSA" ? { name: "ECDSA", hash: "SHA-256" } : { name: privateKey.algorithm.name };
	const signature = await crypto.subtle.sign(params, privateKey, new TextEncoder().encode(input));
	return `${input}.${b64u(signature)}`;
}

/** The public members of a key as a JWK, in the order a client library might send them. */
export async function publicJwk(publicKey: CryptoKey): Promise<Json> {
	const { kty, crv, x, y, n, e } = await crypto.subtle.exportKey("jwk", publicKey);
	return kty === "RSA" ? { kty, n, e } : { kty, crv, x, y };
}

/** RFC 7638 thumbprint, for the tests' own use. */
export async function thumbprint(jwk: Json): Promise<string> {
	const members = jwk.kty === "RSA" ? ["e", "kty", "n"] : jwk.kty === "OKP" ? ["crv", "kty", "x"] : ["crv", "kty", "x", "y"];
	return sha256(JSON.stringify(Object.fromEntries(members.map((m) => [m, jwk[m]]))));
}

export interface Client {
	keys: webcrypto.CryptoKeyPair;
	jwk: Json;
	jkt: string;
}

export async function newClient(): Promise<Client> {
	const keys = await es256KeyPair();
	const jwk = await publicJwk(keys.publicKey);
	return { keys, jwk, jkt: await thumbprint(jwk) };
}

export interface AuthorizationServer {
	keys: webcrypto.CryptoKeyPair;
	/** An RFC 9068 access token, bound to jkt when one is given. */
	issue(jkt: string | undefined, extra?: Json, header?: Json): Promise<string>;
}

export async function newAuthorizationServer(now: () => number): Promise<AuthorizationServer> {
	const keys = await es256KeyPair();
	return {
		keys,
		issue: (jkt, extra = {}, header = {}) => {
			const iat = Math.floor(now() / 1000);
			const claims: Json = {
				iss: ISSUER,
				aud: AUDIENCE,
				sub: "user-4417",
				client_id: "photo-printer",
				iat,
				exp: iat + 300,
				jti: crypto.randomUUID(),
				...(jkt === undefined ? {} : { cnf: { jkt } }),
				...extra,
			};
			return signJws(keys.privateKey, { typ: "at+jwt", alg: "ES256", kid: "as-2027", ...header }, claims);
		},
	};
}

export interface ProofOptions {
	htm?: string;
	htu?: string;
	iat?: number;
	jti?: string;
	nonce?: string;
	/** The access token to hash into ath; omit for no ath claim. */
	token?: string;
	/** Header members to add or replace. */
	header?: Json;
	/** Payload members to add or replace. */
	claims?: Json;
}

/** A DPoP proof signed by the client's key, with its public key in the header. */
export async function proof(client: Client, options: ProofOptions = {}): Promise<string> {
	const payload: Json = {
		jti: options.jti ?? b64u(crypto.getRandomValues(new Uint8Array(16))),
		htm: options.htm ?? "GET",
		htu: options.htu ?? `${ORIGIN}/accounts/42`,
		iat: options.iat ?? T0_SECONDS,
		...(options.token === undefined ? {} : { ath: await sha256(options.token) }),
		...(options.nonce === undefined ? {} : { nonce: options.nonce }),
		...options.claims,
	};
	return signJws(client.keys.privateKey, { typ: "dpop+jwt", alg: "ES256", jwk: client.jwk, ...options.header }, payload);
}

export function dpopRequest(
	token: string,
	dpop: string | undefined,
	init: { url?: string; method?: string; headers?: [string, string][] } = {},
): Request {
	const headers = new Headers(init.headers);
	headers.append("authorization", `DPoP ${token}`);
	if (dpop !== undefined) headers.append("dpop", dpop);
	return new Request(init.url ?? `${ORIGIN}/accounts/42`, { method: init.method ?? "GET", headers });
}
