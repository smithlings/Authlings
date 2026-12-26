// SD-JWT helpers shared by 07 and 08 in this chapter (RFC 9901): an issuer
// that makes Disclosures, digests and decoys, and the holder's side of a
// presentation. Not for production; use a library with full SD-JWT support.

import { Buffer } from "node:buffer";
import crypto, { type webcrypto } from "node:crypto";
import { b64url, type Json, signJws, verifyJws } from "../jws/jws.ts";

/** A Disclosure for an object property (RFC 9901 section 4.2.1). */
export function disclosure(name: string, value: unknown, salt: string = b64url(crypto.randomBytes(16))): string {
	return b64url(JSON.stringify([salt, name, value]));
}

/** The digest of a Disclosure: SHA-256 over the base64url text, base64url encoded (RFC 9901 section 4.2.3). */
export function digest(encodedDisclosure: string): string {
	return crypto.createHash("sha256").update(encodedDisclosure, "ascii").digest("base64url");
}

export interface IssueOptions {
	/** Claims sent in the clear. */
	plain: Json;
	/** Claims made selectively disclosable. */
	selective: Json;
	/** Number of decoy digests (RFC 9901 section 4.2.5). */
	decoys?: number;
	/** The holder's public key, for Key Binding (RFC 9901 section 4.1.2). */
	holderJwk?: webcrypto.JsonWebKey;
	sdAlg?: string;
}

export interface Issued {
	jwt: string;
	/** Disclosures by claim name. */
	disclosures: Record<string, string>;
}

export async function issue(options: IssueOptions, issuerKey: CryptoKey): Promise<Issued> {
	const disclosures: Record<string, string> = {};
	for (const [name, value] of Object.entries(options.selective)) disclosures[name] = disclosure(name, value);
	const digests = Object.values(disclosures).map(digest);
	for (let index = 0; index < (options.decoys ?? 0); index++)
		digests.push(crypto.createHash("sha256").update(crypto.randomBytes(16)).digest("base64url"));
	digests.sort();
	const payload: Json = { ...options.plain, _sd: digests };
	if (options.sdAlg !== undefined) payload._sd_alg = options.sdAlg;
	if (options.holderJwk) payload.cnf = { jwk: options.holderJwk };
	return { jwt: await signJws({ typ: "membership+sd-jwt" }, payload, issuerKey), disclosures };
}

/** `<jwt>~<D1>~...~<DN>~` and, with a Key Binding JWT, `...~<KB-JWT>` (RFC 9901 section 4). */
export function present(jwt: string, selected: readonly string[], keyBindingJwt = ""): string {
	return `${jwt}~${selected.map((entry) => `${entry}~`).join("")}${keyBindingJwt}`;
}

export interface KeyBindingOptions {
	aud: string;
	nonce: string;
	iat: number;
	/** Overrides for the claims or the header, to build a bad presentation. */
	claims?: Json;
	header?: Json;
}

/** The Key Binding JWT of RFC 9901 section 4.3 over the SD-JWT part `<jwt>~<D1>~...~<DN>~`. */
export async function keyBinding(sdJwtPart: string, options: KeyBindingOptions, holderPrivateKey: CryptoKey): Promise<string> {
	const sdHash = crypto.createHash("sha256").update(sdJwtPart, "ascii").digest("base64url");
	return signJws(
		{ typ: "kb+jwt", ...options.header },
		{ iat: options.iat, aud: options.aud, nonce: options.nonce, sd_hash: sdHash, ...options.claims },
		holderPrivateKey,
	);
}

export function publicJwk(key: CryptoKey): Promise<webcrypto.JsonWebKey> {
	return crypto.subtle.exportKey("jwk", key);
}

export function decodeDisclosure(encoded: string): unknown {
	return JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
}

type Disclosed = [name: string, value: unknown];

function parseDisclosure(encoded: string): Disclosed | undefined {
	try {
		const array: unknown = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
		if (!Array.isArray(array) || array.length !== 3 || typeof array[0] !== "string") return undefined;
		const name: unknown = array[1];
		return typeof name === "string" && name !== "_sd" && name !== "..." ? [name, array[2]] : undefined;
	} catch {
		return undefined;
	}
}

/**
 * The processed payload of an `<jwt>~<D1>~...~<DN>~` SD-JWT: the solved
 * verifier of 07_sd_jwt_disclosures, kept here so 08 can build on it.
 */
export async function processSdJwt(sdJwtPart: string, issuerKey: CryptoKey): Promise<Json | undefined> {
	const [jwt = "", ...disclosures] = sdJwtPart.split("~");
	if (disclosures.pop() !== "") return undefined;
	const issuer = await verifyJws(jwt, issuerKey);
	if (!issuer) return undefined;
	const { _sd, _sd_alg, ...claims } = issuer.payload;
	if (_sd_alg !== undefined && _sd_alg !== "sha-256") return undefined;
	const byDigest = new Map<string, Disclosed>();
	for (const encoded of disclosures) {
		const parsed = parseDisclosure(encoded);
		if (!parsed) return undefined;
		byDigest.set(digest(encoded), parsed);
	}
	const referenced = new Set<string>();
	for (const entry of Array.isArray(_sd) ? _sd : []) {
		const found = typeof entry === "string" ? byDigest.get(entry) : undefined;
		if (!found) continue;
		if (Object.hasOwn(claims, found[0])) return undefined;
		claims[found[0]] = found[1];
		referenced.add(entry);
	}
	return referenced.size === byDigest.size ? claims : undefined;
}
