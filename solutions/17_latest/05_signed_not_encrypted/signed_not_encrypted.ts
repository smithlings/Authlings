// A JWE proves only that someone had the recipient's public key, which is
// everyone. A decoder that returns claims from a JWE as readily as from a
// JWS lets anyone mint "verified" tokens by encrypting a claim set to the
// server (CVE-2023-51774, the json-jwt gem). RFC 8725bis (draft -10)
// section 3.3: "Libraries MUST allow the recipient to distinguish between
// Unsecured JWTs, signed JWTs (JWSes), encrypted JWTs (JWEs), and signed
// and encrypted JWTs (Nested JWTs)", because "authentication use cases
// typically require the use of signed JWTs".
//
//	if (decoded.kind === "jwe") log("encrypted token from", ip);
//
// TODO:
//  1. In verifyAccessToken, accept only what decode reports as a JWS.
//     decode itself is correct: it verifies a JWS and decrypts a JWE.

export interface Keys {
	/** The issuer's ES256 public key. */
	issuer: CryptoKey;
	/** This server's RSA-OAEP-256 private key, for tokens encrypted to it. */
	decryption: CryptoKey;
}

type Claims = Record<string, unknown>;
type Decoded = { kind: "jws"; claims: Claims } | { kind: "jwe"; claims: Claims };

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const bytes = (segment: string): Uint8Array<ArrayBuffer> => Uint8Array.fromBase64(segment, { alphabet: "base64url" });

function object(data: Uint8Array): Claims {
	const value: unknown = JSON.parse(decoder.decode(data));
	if (typeof value !== "object" || value === null || Array.isArray(value)) throw new TypeError("not a JSON object");
	return value as Claims;
}

async function decodeJws([header, payload, signature]: string[], key: CryptoKey): Promise<Decoded | undefined> {
	if (header === undefined || payload === undefined || signature === undefined) return undefined;
	if (object(bytes(header)).alg !== "ES256") return undefined;
	const valid = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		key,
		bytes(signature),
		encoder.encode(`${header}.${payload}`),
	);
	return valid ? { kind: "jws", claims: object(bytes(payload)) } : undefined;
}

async function decodeJwe([header, encryptedKey, iv, ciphertext, tag]: string[], key: CryptoKey): Promise<Decoded | undefined> {
	if (header === undefined || encryptedKey === undefined || iv === undefined || ciphertext === undefined || tag === undefined)
		return undefined;
	const { alg, enc } = object(bytes(header));
	if (alg !== "RSA-OAEP-256" || enc !== "A256GCM") return undefined;
	const cek = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, key, bytes(encryptedKey));
	const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]);
	const sealed = new Uint8Array([...bytes(ciphertext), ...bytes(tag)]);
	const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(iv), additionalData: encoder.encode(header) }, aes, sealed);
	return { kind: "jwe", claims: object(new Uint8Array(plaintext)) };
}

/** Verifies a JWS or decrypts a JWE, and says which it was. */
async function decode(token: string, keys: Keys): Promise<Decoded | undefined> {
	const segments = token.split(".");
	try {
		if (segments.length === 3) return await decodeJws(segments, keys.issuer);
		if (segments.length === 5) return await decodeJwe(segments, keys.decryption);
		return undefined;
	} catch {
		return undefined;
	}
}

/** The claims of an access token the issuer signed, or undefined. */
export async function verifyAccessToken(token: string, keys: Keys): Promise<Claims | undefined> {
	const decoded = await decode(token, keys);
	if (decoded?.kind !== "jws") return undefined;
	return decoded.claims;
}
