// oauth4webapi (Filip Skokan) validates a JWT access token and its DPoP proof:
// it refuses a proof from another key, a wrong htm or ath, and a bound token
// sent as Bearer. It accepts an unbound token unless you pass requireDPoP,
// allows every algorithm unless you pass signingAlgorithms, takes htu from the
// URL of the Request you hand it, never reads the proof's nonce, never stores
// the jti, and accepts any proof within 300 s either side of now.
//
// Attack: an unbound token on a DPoP-only API; a proof made for another host
// replayed here; one proof sent twice. RFC 9449 section 11.1: servers "can
// store the jti value of each DPoP proof for the time window in which the
// respective DPoP proof JWT would be accepted".
//
//	oauth.validateJwtAccessToken(as, request, audience, { requireDPoP: true })
//
// TODO:
//  1. Pass requireDPoP: true and signingAlgorithms: ["ES256"].
//  2. Give the library a Request built from config.origin, the path and query.
//  3. After it, refuse a proof whose nonce config.nonces.check rejects
//     (throw NonceRequired), then record the proof in config.store.
//  4. Set REPLAY_TTL_SECONDS to cover the library's whole window, in whole seconds.
import * as oauth from "oauth4webapi";

type Json = Record<string, unknown>;

export interface ReplayStore {
	setIfAbsent(key: string, ttlSeconds: number): Promise<boolean>;
}

export interface Nonces {
	issue(): Promise<string>;
	check(nonce: unknown): Promise<boolean>;
}

export interface Config {
	/** "https://api.example.com": configured, never read from a request. */
	origin: string;
	issuer: string;
	jwksUri: string;
	audience: string;
	/** Used for the issuer's JWKS and nothing else. */
	fetch: typeof fetch;
	store: ReplayStore;
	nonces: Nonces;
}

export class NonceRequired extends Error {}

/** How long a recorded proof must be remembered, in seconds. */
export const REPLAY_TTL_SECONDS = 601;

/** The payload of the DPoP header. Call it only after the library has verified the proof. */
export function proofClaims(request: Request): Json {
	const payload = (request.headers.get("dpop") ?? "").split(".")[1] ?? "";
	return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Json;
}

/** `${jkt}:${hash of jti}`, as in the replay exercises. */
export async function replayKey(jkt: string, jti: string): Promise<string> {
	return `${jkt}:${Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(jti))).toString("base64url")}`;
}

export async function authenticate(request: Request, config: Config, as: oauth.AuthorizationServer): Promise<oauth.JWTAccessTokenClaims> {
	const { pathname, search } = new URL(request.url);
	const configured = new Request(`${config.origin}${pathname}${search}`, { method: request.method, headers: request.headers });
	const claims = await oauth.validateJwtAccessToken(as, configured, config.audience, {
		requireDPoP: true,
		signingAlgorithms: ["ES256"],
		[oauth.customFetch]: (url, options) => config.fetch(url, options),
	});

	const proof = proofClaims(request);
	if (!(await config.nonces.check(proof.nonce))) throw new NonceRequired("the DPoP proof has no current server nonce");
	const jkt = claims.cnf?.jkt;
	if (typeof jkt !== "string" || typeof proof.jti !== "string") throw new Error("the library accepted a proof without jkt or jti");
	if (!(await config.store.setIfAbsent(await replayKey(jkt, proof.jti), REPLAY_TTL_SECONDS)))
		throw new Error("DPoP proof was already used");
	return claims;
}

export function createResource(config: Config): (request: Request) => Promise<Response> {
	const as: oauth.AuthorizationServer = { issuer: config.issuer, jwks_uri: config.jwksUri };
	const challenge = 'DPoP algs="ES256"';
	return async (request) => {
		// RFC 6750 section 3.1: a request with no credentials gets no error code.
		if (!request.headers.has("authorization")) return new Response(null, { status: 401, headers: { "www-authenticate": challenge } });
		try {
			const claims = await authenticate(request, config, as);
			return Response.json({ sub: claims.sub });
		} catch (error) {
			if (error instanceof NonceRequired) {
				const headers = {
					"www-authenticate": `${challenge}, error="use_dpop_nonce"`,
					"dpop-nonce": await config.nonces.issue(),
					"cache-control": "no-store",
				};
				return new Response(null, { status: 401, headers });
			}
			return new Response(null, { status: 401, headers: { "www-authenticate": `${challenge}, error="invalid_token"` } });
		}
	};
}
