// A fake WebAuthn authenticator, plus the parsing a Relying Party needs to
// read what it produces. The WebAuthn chapter is about the Relying Party's
// checks, so this file plays the browser and the authenticator: it writes
// real clientDataJSON (WebAuthn Level 3 section 5.8.1.1), real authenticator
// data (section 6.1) with attested credential data and a COSE key (section
// 6.5.1, RFC 9052 section 7, RFC 9053 sections 7.1 and 7.2), real attestation
// objects in the none and packed self formats (sections 6.5.4, 8.2 and 8.7),
// and real signatures (section 6.5.5) from WebCrypto keys made at test time.
// @simplewebauthn/server accepts its output.
//
// Unlike a browser, it does not check that the origin belongs to the RP ID:
// a test passes whatever origin a faulty or hostile client would write. The
// authenticator part does enforce credential scope, unless a test asks for
// a fault with `tamper`.

import { type Bytes, type CborMap, type CborValue, decodeCbor, decodeCborPrefix, encodeCbor } from "./cbor.ts";
import { ed25519KeyPair, es256KeyPair } from "./keys.ts";

/** COSE algorithm identifiers (IANA COSE Algorithms registry, RFC 9053 section 2). */
export const COSE_ALG = { ES256: -7, EdDSA: -8 } as const;
export type CoseAlgorithm = (typeof COSE_ALG)[keyof typeof COSE_ALG];

/** Flag bits of authenticator data, WebAuthn Level 3 section 6.1. Bit 0 is the least significant. */
export const FLAG = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 } as const;

export interface AuthenticatorOptions {
	/** The credential key type. "Ed25519" is COSE alg -8 (EdDSA) with crv 6, as WebAuthn section 5.8.5 requires. */
	readonly algorithm: "ES256" | "Ed25519";
	/**
	 * "synced": a multi-device passkey. BE and BS are set (section 6.1.3) and
	 * signCount stays 0: an authenticator with no counter leaves it at zero
	 * (section 6.1.1).
	 * "device-bound": a security key. BE and BS are clear and signCount goes
	 * up by one on every assertion.
	 */
	readonly kind: "synced" | "device-bound";
	/** The authenticator's AAGUID, 16 bytes. Default: 16 zero bytes, which carries no model information. */
	readonly aaguid?: Uint8Array;
}

/** Faults a test can ask for. Each is applied before signing, as a broken or hostile authenticator would. */
export interface Tamper {
	/** Put SHA-256 of this RP ID in rpIdHash: an authenticator that ignores credential scope. */
	readonly rpIdHashOf?: string;
	/** Write this clientDataJSON type instead of "webauthn.create" or "webauthn.get". */
	readonly type?: string;
	/** Use this flags byte instead of the computed one. */
	readonly flags?: number;
	/** Report this signCount instead of the stored counter. */
	readonly signCount?: number;
}

interface CeremonyInput {
	readonly rpId: string;
	/** The origin the client writes into clientDataJSON, such as "https://example.com". */
	readonly origin: string;
	/** The challenge bytes the Relying Party sent. clientDataJSON carries their base64url form. */
	readonly challenge: Uint8Array;
	/** Whether the authenticator verified the user (PIN or biometric): sets UV. */
	readonly userVerified: boolean;
	/** Whether a test of user presence passed: sets UP. Default true; false models a silent ceremony. */
	readonly userPresent?: boolean;
	readonly crossOrigin?: boolean;
	readonly topOrigin?: string;
	/** Authenticator extension outputs. When present, ED is set and the map follows the other data. */
	readonly extensions?: CborMap;
	readonly tamper?: Tamper;
}

export interface RegistrationInput extends CeremonyInput {
	/** The user handle (user.id) the Relying Party chose for the account. */
	readonly userHandle: Uint8Array;
	/** "none" (section 8.7) or "packed-self": packed with no x5c, signed by the credential key (section 8.2). */
	readonly attestation: "none" | "packed-self";
	/** The credential ID to use. Default: 32 random bytes. */
	readonly credentialId?: Uint8Array;
}

export interface AssertionInput extends CeremonyInput {
	/** Which credential to use. Default: the only credential for rpId, as a discoverable credential would be found. */
	readonly credentialId?: Uint8Array;
}

/** The JSON a browser sends for a registration (PublicKeyCredential.toJSON(), WebAuthn section 5.1). */
export interface RegistrationResponseJSON {
	id: string;
	rawId: string;
	type: "public-key";
	authenticatorAttachment: "platform" | "cross-platform";
	clientExtensionResults: Record<string, never>;
	response: {
		clientDataJSON: string;
		attestationObject: string;
		authenticatorData: string;
		transports: string[];
		publicKey: string;
		publicKeyAlgorithm: number;
	};
}

/** The JSON a browser sends for an assertion (PublicKeyCredential.toJSON(), WebAuthn section 5.1). */
export interface AuthenticationResponseJSON {
	id: string;
	rawId: string;
	type: "public-key";
	authenticatorAttachment: "platform" | "cross-platform";
	clientExtensionResults: Record<string, never>;
	response: {
		clientDataJSON: string;
		authenticatorData: string;
		signature: string;
		userHandle: string;
	};
}

export interface Registration {
	readonly credentialId: Bytes;
	/** The credential public key as a COSE_Key, the bytes stored in the credential record. */
	readonly publicKey: Bytes;
	readonly algorithm: CoseAlgorithm;
	readonly clientDataJSON: Bytes;
	readonly attestationObject: Bytes;
	/** The authData inside attestationObject, for convenience. */
	readonly authenticatorData: Bytes;
	readonly json: RegistrationResponseJSON;
}

export interface Assertion {
	readonly credentialId: Bytes;
	readonly clientDataJSON: Bytes;
	readonly authenticatorData: Bytes;
	readonly signature: Bytes;
	readonly userHandle: Bytes;
	readonly json: AuthenticationResponseJSON;
}

export interface Authenticator {
	/** Creates a credential scoped to input.rpId and returns what the browser would send. */
	register(input: RegistrationInput): Promise<Registration>;
	/** Signs an assertion with a credential scoped to input.rpId. */
	authenticate(input: AssertionInput): Promise<Assertion>;
	/** A copy holding the same private keys and counters, which then move on independently: a cloned security key. */
	clone(): Authenticator;
}

interface Credential {
	readonly id: Bytes;
	readonly rpId: string;
	readonly userHandle: Bytes;
	readonly privateKey: CryptoKey;
	signCount: number;
}

const encoder = new TextEncoder();

export function createAuthenticator(options: AuthenticatorOptions): Authenticator {
	if (options.algorithm !== "ES256" && options.algorithm !== "Ed25519") {
		throw new TypeError(`authenticator: algorithm must be "ES256" or "Ed25519", got ${String(options.algorithm)}`);
	}
	if (options.kind !== "synced" && options.kind !== "device-bound") {
		throw new TypeError(`authenticator: kind must be "synced" or "device-bound", got ${String(options.kind)}`);
	}
	const aaguid = options.aaguid ?? new Uint8Array(16);
	if (aaguid.length !== 16) throw new TypeError(`authenticator: aaguid must be 16 bytes, got ${aaguid.length}`);
	return build(options, aaguid.slice(), []);
}

function build(options: AuthenticatorOptions, aaguid: Uint8Array, credentials: Credential[]): Authenticator {
	const synced = options.kind === "synced";
	const algorithm = options.algorithm === "ES256" ? COSE_ALG.ES256 : COSE_ALG.EdDSA;
	const attachment = synced ? "platform" : "cross-platform";

	return {
		async register(input) {
			if (input.attestation !== "none" && input.attestation !== "packed-self") {
				throw new TypeError(`authenticator: attestation must be "none" or "packed-self", got ${String(input.attestation)}`);
			}
			const credentialId = input.credentialId?.slice() ?? crypto.getRandomValues(new Uint8Array(32));
			if (credentialId.length < 16 || credentialId.length > 1023) {
				// Section 6.5.1: credentialIdLength "MUST be <= 1023". Section 4: a
				// generated credential ID is "At least 16 bytes".
				throw new RangeError(`authenticator: a credential ID must be 16 to 1023 bytes, got ${credentialId.length}`);
			}
			const pair = options.algorithm === "ES256" ? await es256KeyPair() : await ed25519KeyPair();
			const publicKey = await coseKeyFromCryptoKey(pair.publicKey, algorithm);
			const clientDataJSON = serializeClientData(clientFields(input, "webauthn.create"));
			const authenticatorData = buildAuthenticatorData({
				rpIdHash: await sha256(encoder.encode(input.tamper?.rpIdHashOf ?? input.rpId)),
				flags: input.tamper?.flags ?? flagsFor(input, synced) | FLAG.AT,
				signCount: input.tamper?.signCount ?? 0,
				attestedCredentialData: { aaguid, credentialId, publicKey },
				...(input.extensions === undefined ? {} : { extensions: input.extensions }),
			});
			let attStmt: CborMap = new Map();
			if (input.attestation === "packed-self") {
				const signed = concat(authenticatorData, await sha256(clientDataJSON));
				attStmt = new Map<string, CborValue>([
					["alg", algorithm],
					["sig", await sign(pair.privateKey, algorithm, signed)],
				]);
			}
			const attestationObject = buildAttestationObject(input.attestation === "none" ? "none" : "packed", authenticatorData, attStmt);
			credentials.push({
				id: credentialId,
				rpId: input.rpId,
				userHandle: input.userHandle.slice(),
				privateKey: pair.privateKey,
				signCount: 0,
			});
			const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
			const id = toBase64url(credentialId);
			return {
				credentialId: credentialId.slice(),
				publicKey,
				algorithm,
				clientDataJSON,
				attestationObject,
				authenticatorData,
				json: {
					id,
					rawId: id,
					type: "public-key",
					authenticatorAttachment: attachment,
					clientExtensionResults: {},
					response: {
						clientDataJSON: toBase64url(clientDataJSON),
						attestationObject: toBase64url(attestationObject),
						authenticatorData: toBase64url(authenticatorData),
						transports: synced ? ["hybrid", "internal"] : ["usb"],
						publicKey: toBase64url(spki),
						publicKeyAlgorithm: algorithm,
					},
				},
			};
		},

		async authenticate(input) {
			const credential = pick(credentials, input);
			if (!synced) credential.signCount += 1;
			const clientDataJSON = serializeClientData(clientFields(input, "webauthn.get"));
			const authenticatorData = buildAuthenticatorData({
				rpIdHash: await sha256(encoder.encode(input.tamper?.rpIdHashOf ?? input.rpId)),
				flags: input.tamper?.flags ?? flagsFor(input, synced),
				signCount: input.tamper?.signCount ?? credential.signCount,
				...(input.extensions === undefined ? {} : { extensions: input.extensions }),
			});
			const signature = await sign(credential.privateKey, algorithm, concat(authenticatorData, await sha256(clientDataJSON)));
			const id = toBase64url(credential.id);
			return {
				credentialId: credential.id.slice(),
				clientDataJSON,
				authenticatorData,
				signature,
				userHandle: credential.userHandle.slice(),
				json: {
					id,
					rawId: id,
					type: "public-key",
					authenticatorAttachment: attachment,
					clientExtensionResults: {},
					response: {
						clientDataJSON: toBase64url(clientDataJSON),
						authenticatorData: toBase64url(authenticatorData),
						signature: toBase64url(signature),
						userHandle: toBase64url(credential.userHandle),
					},
				},
			};
		},

		clone() {
			return build(
				options,
				aaguid,
				credentials.map((credential) => ({ ...credential })),
			);
		},
	};
}

function pick(credentials: readonly Credential[], input: AssertionInput): Credential {
	// Section 6.3.3: the authenticator only uses credentials scoped to the RP ID it was given.
	const scoped = credentials.filter((credential) => credential.rpId === input.rpId);
	if (input.credentialId !== undefined) {
		const wanted = input.credentialId;
		const found = scoped.find((credential) => equalBytes(credential.id, wanted));
		if (found === undefined) throw new Error(`authenticator: no credential with that ID is scoped to ${input.rpId}`);
		return found;
	}
	const [only, ...others] = scoped;
	if (only === undefined) throw new Error(`authenticator: no credential is scoped to ${input.rpId}`);
	if (others.length > 0) throw new Error(`authenticator: several credentials are scoped to ${input.rpId}; pass credentialId`);
	return only;
}

function flagsFor(input: CeremonyInput, synced: boolean): number {
	let flags = 0;
	if (input.userPresent ?? true) flags |= FLAG.UP;
	if (input.userVerified) flags |= FLAG.UV;
	if (synced) flags |= FLAG.BE | FLAG.BS;
	if (input.extensions !== undefined) flags |= FLAG.ED;
	return flags;
}

function clientFields(input: CeremonyInput, type: string): ClientDataFields {
	return {
		type: input.tamper?.type ?? type,
		challenge: input.challenge,
		origin: input.origin,
		...(input.crossOrigin === undefined ? {} : { crossOrigin: input.crossOrigin }),
		...(input.topOrigin === undefined ? {} : { topOrigin: input.topOrigin }),
	};
}

export interface ClientDataFields {
	readonly type: string;
	/** The raw challenge. The JSON carries its base64url form. */
	readonly challenge: Uint8Array;
	readonly origin: string;
	readonly crossOrigin?: boolean;
	readonly topOrigin?: string;
}

/** The JSON-compatible serialization of client data, WebAuthn Level 3 section 5.8.1.1, as UTF-8 bytes. */
export function serializeClientData(fields: ClientDataFields): Bytes {
	let json = `{"type":${ccdToString(fields.type)}`;
	json += `,"challenge":${ccdToString(toBase64url(fields.challenge))}`;
	json += `,"origin":${ccdToString(fields.origin)}`;
	json += `,"crossOrigin":${fields.crossOrigin === true ? "true" : "false"}`;
	if (fields.topOrigin !== undefined) json += `,"topOrigin":${ccdToString(fields.topOrigin)}`;
	return encoder.encode(`${json}}`);
}

function ccdToString(value: string): string {
	let out = '"';
	for (const char of value) {
		const point = char.codePointAt(0) ?? 0;
		if (point === 0x22) out += '\\"';
		else if (point === 0x5c) out += "\\\\";
		// Section 5.8.1.1 passes U+0020 and above through. A lone surrogate
		// has no UTF-8 encoding, so it takes the \u form like a control code.
		else if (point >= 0x20 && (point < 0xd800 || point > 0xdfff)) out += char;
		else out += `\\u${point.toString(16).padStart(4, "0")}`;
	}
	return `${out}"`;
}

export interface AttestedCredentialData {
	readonly aaguid: Uint8Array;
	readonly credentialId: Uint8Array;
	/** The COSE_Key bytes. */
	readonly publicKey: Uint8Array;
}

export interface AuthenticatorDataFields {
	readonly rpIdHash: Uint8Array;
	readonly flags: number;
	readonly signCount: number;
	readonly attestedCredentialData?: AttestedCredentialData;
	readonly extensions?: CborMap;
}

/**
 * Lays out authenticator data, WebAuthn Level 3 section 6.1, from the fields
 * given, without checking that the flags agree with them. Tests use it to
 * build the malformed or stolen data an attacker would send.
 */
export function buildAuthenticatorData(fields: AuthenticatorDataFields): Bytes {
	if (fields.rpIdHash.length !== 32) throw new RangeError(`authenticator: rpIdHash must be 32 bytes, got ${fields.rpIdHash.length}`);
	if (!Number.isInteger(fields.flags) || fields.flags < 0 || fields.flags > 0xff) {
		throw new RangeError(`authenticator: flags must be one byte, got ${fields.flags}`);
	}
	if (!Number.isInteger(fields.signCount) || fields.signCount < 0 || fields.signCount > 0xffffffff) {
		throw new RangeError(`authenticator: signCount must be a 32-bit unsigned integer, got ${fields.signCount}`);
	}
	const head = new Uint8Array(37);
	head.set(fields.rpIdHash, 0);
	head[32] = fields.flags;
	new DataView(head.buffer).setUint32(33, fields.signCount);
	const parts: Uint8Array[] = [head];
	const attested = fields.attestedCredentialData;
	if (attested !== undefined) {
		if (attested.aaguid.length !== 16) throw new RangeError(`authenticator: aaguid must be 16 bytes, got ${attested.aaguid.length}`);
		if (attested.credentialId.length > 0xffff) throw new RangeError("authenticator: credentialIdLength is a 16-bit field");
		const length = new Uint8Array(2);
		new DataView(length.buffer).setUint16(0, attested.credentialId.length);
		parts.push(attested.aaguid, length, attested.credentialId, attested.publicKey);
	}
	if (fields.extensions !== undefined) parts.push(encodeCbor(fields.extensions));
	return concat(...parts);
}

/** An attestation object, WebAuthn Level 3 section 6.5.4: the CBOR map {fmt, attStmt, authData}. */
export function buildAttestationObject(fmt: string, authenticatorData: Uint8Array, attStmt: CborMap): Bytes {
	return encodeCbor(
		new Map<string, CborValue>([
			["fmt", fmt],
			["attStmt", attStmt],
			["authData", authenticatorData],
		]),
	);
}

/** Attested credential data as read: copies, over plain ArrayBuffers. */
export interface ReadCredentialData {
	readonly aaguid: Bytes;
	readonly credentialId: Bytes;
	readonly publicKey: Bytes;
}

export interface ParsedAuthenticatorData {
	readonly rpIdHash: Bytes;
	readonly flags: {
		readonly up: boolean;
		readonly uv: boolean;
		readonly be: boolean;
		readonly bs: boolean;
		readonly at: boolean;
		readonly ed: boolean;
		/** The whole flags byte. */
		readonly value: number;
	};
	readonly signCount: number;
	readonly attestedCredentialData?: ReadCredentialData;
	readonly extensions?: CborMap;
}

/** The largest COSE key or extensions map accepted inside authenticator data, in bytes. An RSA-4096 COSE key is under 600. */
const MAX_EMBEDDED_CBOR = 2048;

/**
 * Reads authenticator data, WebAuthn Level 3 section 6.1. It refuses data
 * shorter than 37 bytes, attested credential data or extensions that the AT
 * and ED flags do not announce, and trailing bytes. It checks layout only:
 * every policy check (rpIdHash, flags, signCount, credential ID length) is
 * the caller's.
 */
export function parseAuthenticatorData(bytes: Uint8Array): ParsedAuthenticatorData {
	if (bytes.length < 37) throw new Error(`authenticator data: ${bytes.length} bytes, at least 37 expected (section 6.1)`);
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const value = bytes[32] ?? 0;
	const flags = {
		up: (value & FLAG.UP) !== 0,
		uv: (value & FLAG.UV) !== 0,
		be: (value & FLAG.BE) !== 0,
		bs: (value & FLAG.BS) !== 0,
		at: (value & FLAG.AT) !== 0,
		ed: (value & FLAG.ED) !== 0,
		value,
	};
	let offset = 37;
	let attestedCredentialData: ReadCredentialData | undefined;
	if (flags.at) {
		if (bytes.length < offset + 18) throw new Error("authenticator data: AT is set but attested credential data is truncated");
		const aaguid = bytes.slice(offset, offset + 16);
		const idLength = view.getUint16(offset + 16);
		offset += 18;
		if (bytes.length < offset + idLength) throw new Error("authenticator data: the credential ID runs past the end");
		const credentialId = bytes.slice(offset, offset + idLength);
		offset += idLength;
		const key = decodeCborPrefix(bytes.subarray(offset, offset + Math.min(MAX_EMBEDDED_CBOR, bytes.length - offset)), {
			maxBytes: MAX_EMBEDDED_CBOR,
		});
		if (!(key.value instanceof Map)) throw new Error("authenticator data: the credential public key is not a CBOR map");
		const publicKey = bytes.slice(offset, offset + key.length);
		offset += key.length;
		attestedCredentialData = { aaguid, credentialId, publicKey };
	}
	let extensions: CborMap | undefined;
	if (flags.ed) {
		const rest = bytes.subarray(offset);
		const decoded = decodeCbor(rest, { maxBytes: MAX_EMBEDDED_CBOR });
		if (!(decoded instanceof Map)) throw new Error("authenticator data: extensions are not a CBOR map");
		extensions = decoded;
		offset = bytes.length;
	}
	if (offset !== bytes.length) throw new Error(`authenticator data: ${bytes.length - offset} unexpected bytes after the announced fields`);
	return {
		rpIdHash: bytes.slice(0, 32),
		flags,
		signCount: view.getUint32(33),
		...(attestedCredentialData === undefined ? {} : { attestedCredentialData }),
		...(extensions === undefined ? {} : { extensions }),
	};
}

export interface ParsedAttestationObject {
	readonly fmt: string;
	readonly attStmt: CborMap;
	readonly authData: Uint8Array;
}

/** Decodes an attestation object (section 6.5.4) and checks its three members' types. maxBytes bounds the whole object. */
export function parseAttestationObject(bytes: Uint8Array, maxBytes: number): ParsedAttestationObject {
	const decoded = decodeCbor(bytes, { maxBytes });
	if (!(decoded instanceof Map)) throw new Error("attestation object: not a CBOR map");
	const fmt: CborValue | undefined = decoded.get("fmt");
	const attStmt: CborValue | undefined = decoded.get("attStmt");
	const authData: CborValue | undefined = decoded.get("authData");
	if (typeof fmt !== "string") throw new Error("attestation object: fmt is not a text string");
	if (!(attStmt instanceof Map)) throw new Error("attestation object: attStmt is not a map");
	if (!(authData instanceof Uint8Array)) throw new Error("attestation object: authData is not a byte string");
	if (decoded.size !== 3) throw new Error("attestation object: members other than fmt, attStmt and authData");
	return { fmt, attStmt, authData };
}

/**
 * Imports a COSE_Key credential public key into WebCrypto. Only the two
 * shapes WebAuthn section 5.8.5 pins down are accepted: alg -7 (ES256) with
 * kty 2 (EC2) and crv 1 (P-256), and alg -8 (EdDSA) with kty 1 (OKP) and
 * crv 6 (Ed25519). RFC 9053 section 7.1: "Applications MUST check that the
 * curve and the key type are consistent and reject a key if they are not."
 */
export async function importCoseKey(cosePublicKey: Uint8Array): Promise<{ alg: CoseAlgorithm; key: CryptoKey }> {
	const map = decodeCbor(cosePublicKey, { maxBytes: MAX_EMBEDDED_CBOR });
	if (!(map instanceof Map)) throw new Error("COSE key: not a CBOR map");
	const kty: CborValue | undefined = map.get(1);
	const alg: CborValue | undefined = map.get(3);
	const crv: CborValue | undefined = map.get(-1);
	const x: CborValue | undefined = map.get(-2);
	if (alg === COSE_ALG.ES256 && kty === 2 && crv === 1) {
		const y: CborValue | undefined = map.get(-3);
		if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
			throw new Error("COSE key: an ES256 key needs 32-byte x and y (RFC 9053 section 7.1.1)");
		}
		const raw = concat(Uint8Array.of(0x04), x, y);
		return { alg, key: await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]) };
	}
	if (alg === COSE_ALG.EdDSA && kty === 1 && crv === 6) {
		if (!(x instanceof Uint8Array) || x.length !== 32) throw new Error("COSE key: an Ed25519 key needs a 32-byte x (RFC 9053 section 7.2)");
		return { alg, key: await crypto.subtle.importKey("raw", plain(x), { name: "Ed25519" }, true, ["verify"]) };
	}
	throw new Error(`COSE key: unsupported or inconsistent kty ${String(kty)}, alg ${String(alg)}, crv ${String(crv)}`);
}

/**
 * Verifies a WebAuthn signature with a COSE_Key public key. ES256 signatures
 * arrive DER-encoded (section 6.5.5) and are converted to the r || s form
 * WebCrypto expects; Ed25519 signatures are used as they are.
 */
export async function verifyCoseSignature(cosePublicKey: Uint8Array, signedData: Uint8Array, signature: Uint8Array): Promise<boolean> {
	const { alg, key } = await importCoseKey(cosePublicKey);
	if (alg === COSE_ALG.ES256) {
		let raw: Bytes;
		try {
			raw = ecdsaDerToRaw(signature, 32);
		} catch {
			return false;
		}
		return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, plain(raw), plain(signedData));
	}
	return crypto.subtle.verify({ name: "Ed25519" }, key, plain(signature), plain(signedData));
}

/**
 * Converts a DER Ecdsa-Sig-Value (RFC 3279 section 2.2.3) to the fixed-size
 * r || s form. Refuses anything but a minimal DER SEQUENCE of two positive
 * INTEGERs that fit in size bytes, with nothing after it.
 */
export function ecdsaDerToRaw(der: Uint8Array, size: number): Bytes {
	const fail = (why: string): never => {
		throw new Error(`ECDSA signature: ${why}`);
	};
	if (der[0] !== 0x30) fail("not a DER SEQUENCE");
	const bodyLength = der[1] ?? fail("truncated");
	if (bodyLength >= 0x80 || bodyLength + 2 !== der.length) fail("bad SEQUENCE length");
	const out = new Uint8Array(size * 2);
	let offset = 2;
	for (const half of [0, 1]) {
		if (der[offset] !== 0x02) fail("expected an INTEGER");
		const length = der[offset + 1] ?? fail("truncated");
		const start = offset + 2;
		if (length === 0 || start + length > der.length) fail("bad INTEGER length");
		let value = der.subarray(start, start + length);
		if ((value[0] ?? 0) & 0x80) fail("negative INTEGER");
		if (value[0] === 0 && value.length > 1 && ((value[1] ?? 0) & 0x80) === 0) fail("non-minimal INTEGER");
		if (value[0] === 0 && value.length > 1) value = value.subarray(1);
		if (value.length > size) fail("INTEGER too large");
		out.set(value, half * size + size - value.length);
		offset = start + length;
	}
	if (offset !== der.length) fail("trailing bytes");
	return out;
}

function rawToDer(raw: Uint8Array): Bytes {
	const half = raw.length / 2;
	const integer = (bytes: Uint8Array): Bytes => {
		let start = 0;
		while (start < bytes.length - 1 && bytes[start] === 0) start++;
		const trimmed = bytes.subarray(start);
		const padded = (trimmed[0] ?? 0) & 0x80 ? concat(Uint8Array.of(0), trimmed) : trimmed;
		return concat(Uint8Array.of(0x02, padded.length), padded);
	};
	const body = concat(integer(raw.subarray(0, half)), integer(raw.subarray(half)));
	return concat(Uint8Array.of(0x30, body.length), body);
}

async function sign(privateKey: CryptoKey, alg: CoseAlgorithm, data: Uint8Array): Promise<Bytes> {
	if (alg === COSE_ALG.ES256) {
		return rawToDer(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, plain(data))));
	}
	return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, plain(data)));
}

async function coseKeyFromCryptoKey(publicKey: CryptoKey, alg: CoseAlgorithm): Promise<Bytes> {
	const raw = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
	if (alg === COSE_ALG.ES256) {
		// raw is the uncompressed point 0x04 || x || y; section 5.8.5 forbids the compressed form.
		return encodeCbor(
			new Map<number, CborValue>([
				[1, 2],
				[3, alg],
				[-1, 1],
				[-2, raw.slice(1, 33)],
				[-3, raw.slice(33, 65)],
			]),
		);
	}
	return encodeCbor(
		new Map<number, CborValue>([
			[1, 1],
			[3, alg],
			[-1, 6],
			[-2, raw],
		]),
	);
}

/** WebCrypto takes views over a plain ArrayBuffer, so inputs are copied into one. */
function plain(bytes: Uint8Array): Bytes {
	return new Uint8Array(bytes);
}

export async function sha256(bytes: Uint8Array): Promise<Bytes> {
	return new Uint8Array(await crypto.subtle.digest("SHA-256", plain(bytes)));
}

/** base64url without padding, as WebAuthn section 3 defines it. */
export function toBase64url(bytes: Uint8Array): string {
	return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
}

/** Strict base64url decoding: refuses padding, other alphabets and nonzero trailing bits. */
export function fromBase64url(text: string): Bytes {
	if (text.includes("=")) throw new SyntaxError("base64url: padding is not allowed");
	const bytes = Uint8Array.fromBase64(text, { alphabet: "base64url", lastChunkHandling: "loose" });
	// "loose" ignores nonzero trailing bits and whitespace; re-encoding finds both.
	if (toBase64url(bytes) !== text) throw new SyntaxError("base64url: not the canonical encoding");
	return bytes;
}

export function concat(...parts: readonly Uint8Array[]): Bytes {
	const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
	return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
