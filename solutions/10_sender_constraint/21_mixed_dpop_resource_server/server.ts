// A resource server that takes DPoP-bound tokens, built from the whole
// chapter and from the JOSE and HTTP authentication chapters: one
// Authorization header, an at+jwt with an algorithm allowlist (RFC 9068, RFC
// 8725), every proof check, the replay store last. Its one gap is the nonce.
//
// Attack: proofs made in advance by a script that ran in the client once
// (RFC 9449 section 11.2). A nonce limits them, and a client can only use it
// if the refusal tells it what to do. Section 9: "Resource servers use an
// HTTP 401 (Unauthorized) error code with an accompanying WWW-Authenticate:
// DPoP value and DPoP-Nonce value to accomplish this."
//
//	new Response(null, { status: 401, headers: { "dpop-nonce": nonce } })
//
// TODO:
//  1. In the nonce check, answer a missing or stale nonce with 401,
//     `WWW-Authenticate: DPoP algs="ES256", error="use_dpop_nonce"`, a
//     `DPoP-Nonce` header holding a fresh nonce, and `Cache-Control: no-store`.
//     It must not be the invalid_token answer: the client could not retry.
type Json = Record<string, unknown>;

export interface ReplayStore {
	setIfAbsent(key: string, ttlSeconds: number): Promise<boolean>;
}

export interface Config {
	/** "https://api.example.com": configured, never read from a request. */
	origin: string;
	issuer: string;
	audience: string;
	issuerKey: CryptoKey;
	nonceKey: CryptoKey;
	store: ReplayStore;
	now: () => number;
}

const ALG = "ES256";
const CHALLENGE = `DPoP algs="${ALG}"`;
const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const MAX_AGE_SECONDS = 60;
const FUTURE_SKEW_SECONDS = 5;
const NONCE_MAX_AGE_SECONDS = 60;
const REPLAY_TTL_SECONDS = MAX_AGE_SECONDS + FUTURE_SKEW_SECONDS + 1;
const B64TOKEN = /^(Bearer|DPoP) ([A-Za-z0-9\-._~+/]+=*)$/i;

/** Refuses the request with an invalid_token answer. */
class Refusal extends Error {}

/** The proof's nonce is missing or not current: the client must retry with a fresh one. */
class NonceRequired extends Error {}

const decode = (segment: string): Json => {
	const value: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
	if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Refusal("not a JSON object");
	return value as Json;
};

async function sha256(text: string): Promise<string> {
	return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))).toString("base64url");
}

function nonceMessage(origin: string, second: number): Uint8Array<ArrayBuffer> {
	return new TextEncoder().encode(`dpop-nonce\n${origin}\n${second}`);
}

export async function issueNonce(config: Config): Promise<string> {
	const second = Math.floor(config.now() / 1000);
	const mac = await crypto.subtle.sign("HMAC", config.nonceKey, nonceMessage(config.origin, second));
	return `${second}.${Buffer.from(mac).toString("base64url")}`;
}

async function nonceIsCurrent(nonce: unknown, config: Config): Promise<boolean> {
	const match = typeof nonce === "string" ? /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(nonce) : null;
	if (match === null) return false;
	const second = Number(match[1]);
	const mac = Buffer.from(match[2] ?? "", "base64url");
	if (!(await crypto.subtle.verify("HMAC", config.nonceKey, mac, nonceMessage(config.origin, second)))) return false;
	const age = Math.floor(config.now() / 1000) - second;
	return age >= 0 && age <= NONCE_MAX_AGE_SECONDS;
}

/** Checks an ES256 compact JWS against the key and returns its header and claims. */
async function openJws(jws: string, key: CryptoKey): Promise<[Json, Json]> {
	const parts = jws.split(".");
	const [rawHeader, rawPayload, rawSignature] = parts;
	if (parts.length !== 3 || rawHeader === undefined || rawPayload === undefined || rawSignature === undefined)
		throw new Refusal("not a compact JWS");
	const header = decode(rawHeader);
	if (header.alg !== ALG) throw new Refusal("algorithm is not allowed");
	const signed = new TextEncoder().encode(`${rawHeader}.${rawPayload}`);
	if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(rawSignature, "base64url"), signed)))
		throw new Refusal("signature does not verify");
	return [header, decode(rawPayload)];
}

async function checkToken(token: string, config: Config): Promise<Json> {
	const [header, claims] = await openJws(token, config.issuerKey);
	if (header.typ !== "at+jwt") throw new Refusal("not an access token");
	if (claims.iss !== config.issuer) throw new Refusal("wrong issuer");
	const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (!audiences.includes(config.audience)) throw new Refusal("wrong audience");
	if (typeof claims.exp !== "number" || claims.exp <= config.now() / 1000) throw new Refusal("token expired");
	return claims;
}

async function checkProof(request: Request, token: string, claims: Json, config: Config): Promise<void> {
	const dpop = request.headers.get("dpop");
	if (dpop === null) throw new Refusal("no DPoP proof");
	const rawJwk = decode(dpop.split(".")[0] ?? "").jwk;
	if (typeof rawJwk !== "object" || rawJwk === null) throw new Refusal("proof has no jwk");
	const jwk = rawJwk as Json;
	if (PRIVATE_MEMBERS.some((member) => member in jwk)) throw new Refusal("proof jwk must not contain a private key");
	if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string")
		throw new Refusal("proof key is not P-256");
	const key = await crypto.subtle
		.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"])
		.catch(() => {
			throw new Refusal("proof key is not a valid P-256 point");
		});
	const [header, proof] = await openJws(dpop, key);
	if (header.typ !== "dpop+jwt") throw new Refusal("not a DPoP proof");

	const bound = (claims.cnf as Json | undefined)?.jkt;
	const jkt = await sha256(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
	if (typeof bound !== "string" || bound !== jkt) throw new Refusal("token is not bound to the proof key");
	if (proof.htm !== request.method) throw new Refusal("proof htm does not match");
	if (proof.htu !== `${config.origin}${new URL(request.url).pathname}`) throw new Refusal("proof htu does not match");
	if (proof.ath !== (await sha256(token))) throw new Refusal("proof ath does not match the token");
	const age = config.now() / 1000 - Number(proof.iat);
	if (!(age <= MAX_AGE_SECONDS && age >= -FUTURE_SKEW_SECONDS)) throw new Refusal("proof is not fresh");
	if (typeof proof.jti !== "string") throw new Refusal("proof has no jti");

	if (!(await nonceIsCurrent(proof.nonce, config))) throw new NonceRequired();

	const recorded = await config.store.setIfAbsent(`${jkt}:${await sha256(proof.jti)}`, REPLAY_TTL_SECONDS);
	if (!recorded) throw new Refusal("proof was already used");
}

export function createServer(config: Config): (request: Request) => Promise<Response> {
	return async (request) => {
		const authorization = request.headers.get("authorization");
		// RFC 6750 section 3.1: a request with no credentials gets no error code.
		if (authorization === null) return new Response(null, { status: 401, headers: { "www-authenticate": CHALLENGE } });
		try {
			const match = B64TOKEN.exec(authorization);
			if (match === null) throw new Refusal("one Authorization header with a Bearer or DPoP token is required");
			const scheme = (match[1] ?? "").toLowerCase();
			const token = match[2] ?? "";
			const claims = await checkToken(token, config);
			if (scheme === "bearer") {
				if ("cnf" in claims) throw new Refusal("a sender-constrained access token was received as a bearer token");
			} else {
				await checkProof(request, token, claims, config);
			}
			return Response.json({ sub: claims.sub });
		} catch (error) {
			if (error instanceof NonceRequired) {
				const headers = {
					"www-authenticate": `${CHALLENGE}, error="use_dpop_nonce"`,
					"dpop-nonce": await issueNonce(config),
					"cache-control": "no-store",
				};
				return new Response(null, { status: 401, headers });
			}
			if (error instanceof Refusal || error instanceof SyntaxError) {
				return new Response(null, { status: 401, headers: { "www-authenticate": `${CHALLENGE}, error="invalid_token"` } });
			}
			// The replay store or the key import failed: no check ran to the end, so no access.
			return new Response(null, { status: 503, headers: { "retry-after": "5" } });
		}
	};
}
