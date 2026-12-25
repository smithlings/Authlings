import assert from "node:assert/strict";
import { createHash, createPublicKey, verify as nodeVerify } from "node:crypto";
import { test } from "node:test";
import * as fc from "fast-check";
import {
	type Assertion,
	type AuthenticatorDataFields,
	buildAttestationObject,
	buildAuthenticatorData,
	COSE_ALG,
	concat,
	createAuthenticator,
	ecdsaDerToRaw,
	equalBytes,
	FLAG,
	fromBase64url,
	importCoseKey,
	parseAttestationObject,
	parseAuthenticatorData,
	type Registration,
	serializeClientData,
	sha256,
	toBase64url,
	verifyCoseSignature,
} from "./authenticator.ts";
import { type Bytes, CborError, type CborValue, decodeCbor, encodeCbor } from "./cbor.ts";
import { ed25519KeyPair, es256KeyPair } from "./keys.ts";
import * as vectors from "./vectors/webauthn3.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const RP_ID = "example.com";
const ORIGIN = "https://example.com";
const challenge = Uint8Array.of(...Array.from({ length: 32 }, (_, i) => i));
const userHandle = encoder.encode("user-7f3a");

function hex(text: string): Bytes {
	return Uint8Array.fromHex(text.replaceAll(" ", ""));
}

function register(
	options: Parameters<typeof createAuthenticator>[0],
	extra: Partial<Parameters<ReturnType<typeof createAuthenticator>["register"]>[0]> = {},
) {
	const authenticator = createAuthenticator(options);
	const input = { rpId: RP_ID, origin: ORIGIN, challenge, userHandle, userVerified: true, attestation: "none", ...extra } as const;
	return { authenticator, registered: authenticator.register(input) };
}

const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

function clientData(bytes: Uint8Array): Record<string, unknown> {
	return JSON.parse(decoder.decode(bytes)) as Record<string, unknown>;
}

async function signedBy(assertion: Assertion): Promise<Bytes> {
	return concat(assertion.authenticatorData, await sha256(assertion.clientDataJSON));
}

// WebAuthn Level 3 section 16: the examples a Relying Party and a client are
// meant to check themselves against.
const allVectors = [vectors.es256None, vectors.es256SelfPacked, vectors.es256CrossOrigin, vectors.es256TopOrigin, vectors.ed25519Packed];

test("the section 16 vectors: attestation objects parse and carry the credential, its COSE key and the example.org RP ID hash", async () => {
	const rpIdHash = await sha256(encoder.encode("example.org"));
	for (const vector of allVectors) {
		const { fmt, authData } = parseAttestationObject(hex(vector.registration.attestationObject), 4096);
		assert.ok(fmt === "none" || fmt === "packed", `${vector.section} fmt ${fmt}`);
		const parsed = parseAuthenticatorData(authData);
		assert.deepEqual(parsed.rpIdHash, rpIdHash, `${vector.section} rpIdHash`);
		assert.ok(parsed.flags.at, `${vector.section} AT`);
		assert.deepEqual(parsed.attestedCredentialData?.credentialId, hex(vector.registration.credentialId), `${vector.section} credential ID`);
		assert.equal(parsed.signCount, 0);
		const imported = await importCoseKey(parsed.attestedCredentialData?.publicKey ?? new Uint8Array(0));
		assert.ok(imported.alg === COSE_ALG.ES256 || imported.alg === COSE_ALG.EdDSA);
	}
});

test("the section 16 vectors: the assertion signature verifies with the registered COSE key and fails after any change", async () => {
	for (const vector of allVectors) {
		const { authData } = parseAttestationObject(hex(vector.registration.attestationObject), 4096);
		const publicKey = parseAuthenticatorData(authData).attestedCredentialData?.publicKey ?? new Uint8Array(0);
		const authenticatorData = hex(vector.authentication.authenticatorData);
		const clientDataJSON = hex(vector.authentication.clientDataJSON);
		const signature = hex(vector.authentication.signature);
		const signed = concat(authenticatorData, await sha256(clientDataJSON));
		assert.equal(await verifyCoseSignature(publicKey, signed, signature), true, `${vector.section} signature`);

		const wrongData = authenticatorData.slice();
		wrongData[36] = (wrongData[36] ?? 0) ^ 1;
		assert.equal(
			await verifyCoseSignature(publicKey, concat(wrongData, await sha256(clientDataJSON)), signature),
			false,
			`${vector.section} changed signCount`,
		);
		const wrongClient = clientDataJSON.slice();
		wrongClient[10] = (wrongClient[10] ?? 0) ^ 1;
		assert.equal(
			await verifyCoseSignature(publicKey, concat(authenticatorData, await sha256(wrongClient)), signature),
			false,
			`${vector.section} changed clientDataJSON`,
		);
		const wrongSignature = signature.slice();
		wrongSignature[wrongSignature.length - 1] = (wrongSignature[wrongSignature.length - 1] ?? 0) ^ 1;
		assert.equal(await verifyCoseSignature(publicKey, signed, wrongSignature), false, `${vector.section} changed signature`);
	}
});

test("the section 16 vectors: assertion authenticator data is 37 bytes with UP, UV, BE and BS read from the flags byte", () => {
	for (const vector of allVectors) {
		const bytes = hex(vector.authentication.authenticatorData);
		assert.equal(bytes.length, 37);
		const parsed = parseAuthenticatorData(bytes);
		assert.equal(parsed.flags.at, false);
		assert.equal(parsed.flags.ed, false);
		assert.equal(parsed.flags.up, ((bytes[32] ?? 0) & 1) !== 0);
		assert.equal(parsed.flags.uv, ((bytes[32] ?? 0) & 4) !== 0);
		assert.equal(parsed.flags.be, ((bytes[32] ?? 0) & 8) !== 0);
		assert.equal(parsed.flags.bs, ((bytes[32] ?? 0) & 16) !== 0);
	}
	assert.equal(parseAuthenticatorData(hex(vectors.es256None.authentication.authenticatorData)).flags.value, 0x19);
});

test("the section 16 vectors: the packed self attestation signs authData and the client data hash with the credential key", async () => {
	const vector = vectors.es256SelfPacked;
	const { fmt, attStmt, authData } = parseAttestationObject(hex(vector.registration.attestationObject), 4096);
	assert.equal(fmt, "packed");
	assert.equal(attStmt.get("alg"), COSE_ALG.ES256);
	assert.equal(attStmt.has("x5c"), false);
	const sig = attStmt.get("sig");
	assert.ok(sig instanceof Uint8Array);
	const publicKey = parseAuthenticatorData(authData).attestedCredentialData?.publicKey ?? new Uint8Array(0);
	const signed = concat(authData, await sha256(hex(vector.registration.clientDataJSON)));
	assert.equal(await verifyCoseSignature(publicKey, signed, sig), true);
});

test("the section 16 vectors: serializeClientData writes the bytes of the topOrigin example", () => {
	const written = serializeClientData({
		type: "webauthn.create",
		challenge: hex(vectors.es256TopOrigin.registration.challenge),
		origin: "https://example.org",
		crossOrigin: true,
		topOrigin: "https://example.com",
	});
	assert.equal(written.toHex(), vectors.es256TopOrigin.registration.clientDataJSON);
});

test("the section 16 vectors: a credential ID of 1023 bytes is read whole", () => {
	const longId = hex("3a761a4e1674ad6c4305869435c0eee9c286172c229bb91b48b4ada140c0863417031305cce5b4a27a88d7fe728a5f5a");
	const fields = {
		rpIdHash: new Uint8Array(32),
		flags: FLAG.UP | FLAG.AT,
		signCount: 0,
		attestedCredentialData: {
			aaguid: new Uint8Array(16),
			credentialId: concat(longId, new Uint8Array(1023 - longId.length)),
			publicKey: encodeCbor(new Map([[1, 1]])),
		},
	};
	assert.equal(parseAuthenticatorData(buildAuthenticatorData(fields)).attestedCredentialData?.credentialId.length, 1023);
});

test("flag constants are the bits WebAuthn Level 3 section 6.1 names", () => {
	assert.deepEqual(FLAG, { UP: 0b0000_0001, UV: 0b0000_0100, BE: 0b0000_1000, BS: 0b0001_0000, AT: 0b0100_0000, ED: 0b1000_0000 });
	assert.equal(COSE_ALG.ES256, -7);
	assert.equal(COSE_ALG.EdDSA, -8);
});

test("parseAuthenticatorData reads each flag bit on its own, and keeps the reserved bits in value", () => {
	const names = [
		["up", 0x01],
		["uv", 0x04],
		["be", 0x08],
		["bs", 0x10],
	] as const;
	for (const [name, bit] of names) {
		const flags = parseAuthenticatorData(buildAuthenticatorData({ rpIdHash: new Uint8Array(32), flags: bit, signCount: 0 })).flags;
		for (const other of ["up", "uv", "be", "bs", "at", "ed"] as const) assert.equal(flags[other], other === name, `${name} alone`);
	}
	const reserved = parseAuthenticatorData(buildAuthenticatorData({ rpIdHash: new Uint8Array(32), flags: 0x22, signCount: 0 })).flags;
	assert.equal(reserved.value, 0x22);
	assert.equal(reserved.up, false);
	assert.equal(reserved.uv, false);
});

test("signCount is a big-endian 32-bit unsigned integer", () => {
	const bytes = buildAuthenticatorData({ rpIdHash: new Uint8Array(32), flags: FLAG.UP, signCount: 0x01020304 });
	assert.deepEqual(bytes.slice(33, 37), Uint8Array.of(1, 2, 3, 4));
	assert.equal(parseAuthenticatorData(bytes).signCount, 0x01020304);
	const top = buildAuthenticatorData({ rpIdHash: new Uint8Array(32), flags: 0, signCount: 0xffffffff });
	assert.equal(parseAuthenticatorData(top).signCount, 4294967295);
});

test("buildAuthenticatorData refuses fields that do not fit the layout", () => {
	const base: AuthenticatorDataFields = { rpIdHash: new Uint8Array(32), flags: 0, signCount: 0 };
	const attested = { aaguid: new Uint8Array(16), credentialId: new Uint8Array(16), publicKey: encodeCbor(new Map([[1, 1]])) };
	assert.throws(() => buildAuthenticatorData({ ...base, rpIdHash: new Uint8Array(31) }), RangeError);
	assert.throws(() => buildAuthenticatorData({ ...base, rpIdHash: new Uint8Array(33) }), RangeError);
	for (const flags of [-1, 256, 1.5, Number.NaN])
		assert.throws(() => buildAuthenticatorData({ ...base, flags }), RangeError, String(flags));
	for (const signCount of [-1, 2 ** 32, 1.5, Number.NaN])
		assert.throws(() => buildAuthenticatorData({ ...base, signCount }), RangeError, String(signCount));
	assert.throws(() => buildAuthenticatorData({ ...base, attestedCredentialData: { ...attested, aaguid: new Uint8Array(15) } }), RangeError);
	assert.throws(
		() => buildAuthenticatorData({ ...base, attestedCredentialData: { ...attested, credentialId: new Uint8Array(0x10000) } }),
		RangeError,
	);
});

test("authenticator data round-trips with attested credential data and extensions", () => {
	const publicKey = encodeCbor(
		new Map<number, CborValue>([
			[1, 2],
			[3, -7],
			[-1, 1],
			[-2, new Uint8Array(32).fill(1)],
			[-3, new Uint8Array(32).fill(2)],
		]),
	);
	const credentialId = Uint8Array.of(...Array.from({ length: 20 }, (_, i) => i + 1));
	const aaguid = new Uint8Array(16).fill(9);
	const extensions = new Map<string, CborValue>([["credProtect", 2]]);
	const rpIdHash = new Uint8Array(32).fill(7);
	const bytes = buildAuthenticatorData({
		rpIdHash,
		flags: FLAG.UP | FLAG.AT | FLAG.ED,
		signCount: 5,
		attestedCredentialData: { aaguid, credentialId, publicKey },
		extensions,
	});
	const parsed = parseAuthenticatorData(bytes);
	assert.deepEqual(parsed.rpIdHash, rpIdHash);
	assert.equal(parsed.signCount, 5);
	assert.deepEqual(parsed.attestedCredentialData, { aaguid, credentialId, publicKey });
	assert.deepEqual(parsed.extensions, extensions);
	const withoutExtensions = parseAuthenticatorData(
		buildAuthenticatorData({ rpIdHash, flags: FLAG.AT, signCount: 0, attestedCredentialData: { aaguid, credentialId, publicKey } }),
	);
	assert.equal(withoutExtensions.extensions, undefined);
	const extensionsOnly = parseAuthenticatorData(buildAuthenticatorData({ rpIdHash, flags: FLAG.ED, signCount: 0, extensions }));
	assert.equal(extensionsOnly.attestedCredentialData, undefined);
	assert.deepEqual(extensionsOnly.extensions, extensions);
});

test("parseAuthenticatorData refuses layouts the flags do not announce", () => {
	const head = (flags: number): Bytes => buildAuthenticatorData({ rpIdHash: new Uint8Array(32), flags, signCount: 0 });
	const key = encodeCbor(new Map([[1, 1]]));
	const attestedBytes = (credentialId: Bytes, keyBytes: Bytes = key): Bytes => {
		const length = Uint8Array.of(credentialId.length >> 8, credentialId.length & 0xff);
		return concat(head(FLAG.AT), new Uint8Array(16), length, credentialId, keyBytes);
	};
	for (const length of [0, 1, 36]) assert.throws(() => parseAuthenticatorData(new Uint8Array(length)), /at least 37/, `${length} bytes`);
	assert.throws(
		() => parseAuthenticatorData(concat(head(FLAG.UP), Uint8Array.of(0))),
		/unexpected bytes/,
		"bytes with no flag to announce them",
	);
	assert.throws(() => parseAuthenticatorData(head(FLAG.AT)), /truncated/, "AT with nothing after");
	assert.throws(() => parseAuthenticatorData(concat(head(FLAG.AT), new Uint8Array(17))), /truncated/, "AT with 17 bytes");
	assert.throws(
		() => parseAuthenticatorData(concat(head(FLAG.AT), new Uint8Array(16), Uint8Array.of(0, 20), new Uint8Array(19))),
		/credential ID runs past/,
	);
	assert.throws(() => parseAuthenticatorData(attestedBytes(new Uint8Array(16), new Uint8Array(0))), CborError, "a missing COSE key");
	assert.throws(
		() => parseAuthenticatorData(attestedBytes(new Uint8Array(16), encodeCbor([1]))),
		/not a CBOR map/,
		"a COSE key that is an array",
	);
	assert.throws(
		() => parseAuthenticatorData(attestedBytes(new Uint8Array(16), hex("a1 01 1800"))),
		CborError,
		"a COSE key that is not canonical",
	);
	assert.throws(
		() => parseAuthenticatorData(concat(attestedBytes(new Uint8Array(16)), Uint8Array.of(0))),
		/unexpected bytes/,
		"trailing byte after the key",
	);
	assert.throws(() => parseAuthenticatorData(head(FLAG.ED)), CborError, "ED with nothing after");
	assert.throws(() => parseAuthenticatorData(concat(head(FLAG.ED), encodeCbor([1]))), /not a CBOR map/, "extensions that are an array");
	assert.throws(
		() => parseAuthenticatorData(concat(head(FLAG.ED), encodeCbor(new Map([[1, 1]])), Uint8Array.of(0))),
		CborError,
		"trailing byte after the extensions",
	);
	assert.throws(() => parseAuthenticatorData(concat(head(FLAG.ED), hex("a2 6161 01 6161 02"))), /twice/, "duplicate extension identifiers");
});

test("the COSE key in authenticator data ends where the CBOR item ends, so the extensions that follow it are read", () => {
	const key = encodeCbor(new Map([[1, 1]]));
	const bytes = concat(
		buildAuthenticatorData({ rpIdHash: new Uint8Array(32), flags: FLAG.AT | FLAG.ED, signCount: 0 }),
		new Uint8Array(16),
		Uint8Array.of(0, 16),
		new Uint8Array(16),
		key,
		encodeCbor(new Map([["hmac-secret", true]])),
	);
	const parsed = parseAuthenticatorData(bytes);
	assert.deepEqual(parsed.attestedCredentialData?.publicKey, key);
	assert.deepEqual(parsed.extensions, new Map([["hmac-secret", true]]));
});

test("buildAttestationObject writes fmt, attStmt and authData in CTAP2 order, and parseAttestationObject reads them back", () => {
	const authData = new Uint8Array(37).fill(3);
	const attStmt = new Map<string, CborValue>([
		["alg", -7],
		["sig", Uint8Array.of(1, 2)],
	]);
	const bytes = buildAttestationObject("packed", authData, attStmt);
	assert.deepEqual([...(decodeCbor(bytes, { maxBytes: 200 }) as Map<string, CborValue>).keys()], ["fmt", "attStmt", "authData"]);
	assert.deepEqual(parseAttestationObject(bytes, 200), { fmt: "packed", attStmt, authData });
	assert.deepEqual(parseAttestationObject(buildAttestationObject("none", authData, new Map()), 200).attStmt, new Map());
});

test("parseAttestationObject refuses the wrong shape, extra members, trailing bytes and oversize input", () => {
	const good = new Map<string, CborValue>([
		["fmt", "none"],
		["attStmt", new Map()],
		["authData", new Uint8Array(37)],
	]);
	const variant = (change: (map: Map<string, CborValue>) => void): Bytes => {
		const copy = new Map(good);
		change(copy);
		return encodeCbor(copy);
	};
	assert.throws(() => parseAttestationObject(encodeCbor([1]), 200), /not a CBOR map/);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.set("fmt", 1)),
				200,
			),
		/fmt is not a text string/,
	);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.delete("fmt")),
				200,
			),
		/fmt/,
	);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.set("attStmt", [])),
				200,
			),
		/attStmt is not a map/,
	);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.delete("attStmt")),
				200,
			),
		/attStmt/,
	);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.set("authData", "x")),
				200,
			),
		/authData is not a byte string/,
	);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.delete("authData")),
				200,
			),
		/authData/,
	);
	assert.throws(
		() =>
			parseAttestationObject(
				variant((m) => m.set("extra", 1)),
				200,
			),
		/members other than/,
	);
	assert.throws(() => parseAttestationObject(concat(encodeCbor(good), Uint8Array.of(0)), 200), CborError);
	assert.throws(() => parseAttestationObject(encodeCbor(good), 20), CborError);
});

test("createAuthenticator refuses options that name no algorithm, no kind or a bad AAGUID", () => {
	const ok = { algorithm: "ES256", kind: "synced" } as const;
	assert.throws(() => createAuthenticator({ ...ok, algorithm: "RS256" as "ES256" }), /algorithm must be/);
	assert.throws(() => createAuthenticator({ ...ok, kind: "roaming" as "synced" }), /kind must be/);
	assert.throws(() => createAuthenticator({ ...ok, aaguid: new Uint8Array(15) }), /aaguid must be 16 bytes/);
	assert.doesNotThrow(() => createAuthenticator({ ...ok, aaguid: new Uint8Array(16) }));
});

test("registration writes a COSE key, an AAGUID, a credential ID and signCount 0 into attested credential data", async () => {
	for (const algorithm of ["ES256", "Ed25519"] as const) {
		const aaguid = new Uint8Array(16).fill(0xaa);
		const { registered } = register({ algorithm, kind: "device-bound", aaguid });
		const registration = await registered;
		const parsed = parseAuthenticatorData(registration.authenticatorData);
		assert.deepEqual(parsed.attestedCredentialData?.aaguid, aaguid);
		assert.deepEqual(parsed.attestedCredentialData?.credentialId, registration.credentialId);
		assert.deepEqual(parsed.attestedCredentialData?.publicKey, registration.publicKey);
		assert.equal(registration.credentialId.length, 32);
		assert.equal(parsed.signCount, 0);
		assert.deepEqual(parsed.rpIdHash, await sha256(encoder.encode(RP_ID)));
		const key = decodeCbor(registration.publicKey, { maxBytes: 200 }) as Map<number, CborValue>;
		if (algorithm === "ES256") {
			assert.deepEqual([...key.keys()], [1, 3, -1, -2, -3]);
			assert.deepEqual([key.get(1), key.get(3), key.get(-1)], [2, -7, 1]);
			assert.equal((key.get(-2) as Bytes).length, 32);
			assert.equal((key.get(-3) as Bytes).length, 32);
			assert.equal(registration.algorithm, COSE_ALG.ES256);
		} else {
			assert.deepEqual([...key.keys()], [1, 3, -1, -2]);
			assert.deepEqual([key.get(1), key.get(3), key.get(-1)], [1, -8, 6]);
			assert.equal((key.get(-2) as Bytes).length, 32);
			assert.equal(registration.algorithm, COSE_ALG.EdDSA);
		}
	}
});

test("the default AAGUID is sixteen zero bytes", async () => {
	const { registered } = register({ algorithm: "ES256", kind: "synced" });
	assert.deepEqual(parseAuthenticatorData((await registered).authenticatorData).attestedCredentialData?.aaguid, new Uint8Array(16));
});

test("registration flags: UP and UV follow the input, BE and BS follow the kind, AT is always set", async () => {
	for (const kind of ["synced", "device-bound"] as const) {
		for (const userVerified of [true, false]) {
			for (const userPresent of [true, false]) {
				const { registered } = register({ algorithm: "ES256", kind }, { userVerified, userPresent });
				const { flags } = parseAuthenticatorData((await registered).authenticatorData);
				const label = `${kind} uv ${userVerified} up ${userPresent}`;
				assert.equal(flags.up, userPresent, label);
				assert.equal(flags.uv, userVerified, label);
				assert.equal(flags.be, kind === "synced", label);
				assert.equal(flags.bs, kind === "synced", label);
				assert.equal(flags.at, true, label);
				assert.equal(flags.ed, false, label);
				assert.equal(flags.value & 0b0010_0010, 0, "the reserved bits stay zero (section 6.1)");
			}
		}
	}
});

test("a device-bound authenticator is not backup eligible, and BS is never set without BE", async () => {
	for (const kind of ["synced", "device-bound"] as const) {
		const { authenticator, registered } = register({ algorithm: "ES256", kind });
		await registered;
		for (let i = 0; i < 3; i++) {
			const { flags } = parseAuthenticatorData((await authenticator.authenticate(ceremony)).authenticatorData);
			assert.equal(flags.bs && !flags.be, false, "section 6.1.3: BE 0 with BS 1 is not allowed");
			assert.equal(flags.be, kind === "synced");
		}
	}
});

test("assertion authenticator data is 37 bytes: AT is never set and no credential data is attached (section 6.1)", async () => {
	for (const algorithm of ["ES256", "Ed25519"] as const) {
		const { authenticator, registered } = register({ algorithm, kind: "synced" });
		await registered;
		const assertion = await authenticator.authenticate(ceremony);
		assert.equal(assertion.authenticatorData.length, 37);
		assert.equal(parseAuthenticatorData(assertion.authenticatorData).flags.at, false);
	}
});

test("a synced passkey reports signCount 0 every time, a device-bound key counts up from 1", async () => {
	const synced = register({ algorithm: "ES256", kind: "synced" });
	await synced.registered;
	const bound = register({ algorithm: "ES256", kind: "device-bound" });
	await bound.registered;
	const counts: number[][] = [[], []];
	for (let i = 0; i < 4; i++) {
		counts[0]?.push(parseAuthenticatorData((await synced.authenticator.authenticate(ceremony)).authenticatorData).signCount);
		counts[1]?.push(parseAuthenticatorData((await bound.authenticator.authenticate(ceremony)).authenticatorData).signCount);
	}
	assert.deepEqual(counts, [
		[0, 0, 0, 0],
		[1, 2, 3, 4],
	]);
});

test("each credential has its own counter, and a clone keeps the counters it was copied with and then moves on alone", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "device-bound" });
	const first = await registered;
	const second = await authenticator.register({
		rpId: "example.org",
		origin: "https://example.org",
		challenge,
		userHandle,
		userVerified: true,
		attestation: "none",
	});
	const count = async (who: typeof authenticator, rpId: string): Promise<number> =>
		parseAuthenticatorData((await who.authenticate({ ...ceremony, rpId, origin: `https://${rpId}` })).authenticatorData).signCount;
	assert.equal(await count(authenticator, RP_ID), 1);
	assert.equal(await count(authenticator, RP_ID), 2);
	assert.equal(
		await count(authenticator, "example.org"),
		1,
		"a counter shared across relying parties would be a correlation handle (section 6.1.1)",
	);
	const clone = authenticator.clone();
	assert.equal(await count(authenticator, RP_ID), 3);
	assert.equal(await count(clone, RP_ID), 3, "the clone repeats a value the original already used");
	assert.equal(await count(clone, RP_ID), 4);
	assert.equal(await count(authenticator, RP_ID), 4);
	assert.notDeepEqual(first.credentialId, second.credentialId);
});

test("the clone signs with the same key: its signatures verify under the original's COSE key", async () => {
	const { authenticator, registered } = register({ algorithm: "Ed25519", kind: "device-bound" });
	const registration = await registered;
	const assertion = await authenticator.clone().authenticate(ceremony);
	assert.equal(await verifyCoseSignature(registration.publicKey, await signedBy(assertion), assertion.signature), true);
});

test("an authenticator only uses credentials scoped to the RP ID it is given (section 6.3.3)", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	await registered;
	await assert.rejects(
		authenticator.authenticate({ ...ceremony, rpId: "evil.example.org" }),
		/no credential is scoped to evil.example.org/,
	);
	await assert.rejects(authenticator.authenticate({ ...ceremony, credentialId: new Uint8Array(32).fill(5) }), /no credential with that ID/);
});

test("with several credentials for one RP ID the caller names one, and a credential from another RP ID is not found", async () => {
	const authenticator = createAuthenticator({ algorithm: "ES256", kind: "synced" });
	const input = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true, attestation: "none" } as const;
	const alice = await authenticator.register({ ...input, userHandle: encoder.encode("alice") });
	const bob = await authenticator.register({ ...input, userHandle: encoder.encode("bob") });
	const other = await authenticator.register({
		...input,
		rpId: "example.org",
		origin: "https://example.org",
		userHandle: encoder.encode("carol"),
	});
	await assert.rejects(authenticator.authenticate(ceremony), /several credentials/);
	assert.deepEqual((await authenticator.authenticate({ ...ceremony, credentialId: bob.credentialId })).userHandle, encoder.encode("bob"));
	assert.deepEqual((await authenticator.authenticate({ ...ceremony, credentialId: alice.credentialId })).credentialId, alice.credentialId);
	await assert.rejects(authenticator.authenticate({ ...ceremony, credentialId: other.credentialId }), /no credential with that ID/);
	assert.deepEqual(
		(await authenticator.authenticate({ ...ceremony, rpId: "example.org", origin: "https://example.org" })).userHandle,
		encoder.encode("carol"),
	);
});

test("a supplied credential ID is used when it is 16 to 1023 bytes, and refused outside that", async () => {
	for (const length of [16, 17, 1023]) {
		const credentialId = new Uint8Array(length).fill(length & 0xff);
		const { registered } = register({ algorithm: "ES256", kind: "synced" }, { credentialId });
		const registration = await registered;
		assert.deepEqual(registration.credentialId, credentialId);
		assert.equal(parseAuthenticatorData(registration.authenticatorData).attestedCredentialData?.credentialId.length, length);
	}
	for (const length of [0, 15, 1024]) {
		await assert.rejects(
			register({ algorithm: "ES256", kind: "synced" }, { credentialId: new Uint8Array(length) }).registered,
			RangeError,
			`${length} bytes`,
		);
	}
	const input = new Uint8Array(32).fill(1);
	const { registered } = register({ algorithm: "ES256", kind: "synced" }, { credentialId: input });
	const registration = await registered;
	input.fill(2);
	assert.deepEqual(registration.credentialId, new Uint8Array(32).fill(1), "the authenticator keeps its own copy");
});

test("random credential IDs and keys differ between registrations", async () => {
	const authenticator = createAuthenticator({ algorithm: "ES256", kind: "synced" });
	const input = { rpId: RP_ID, origin: ORIGIN, challenge, userHandle, userVerified: true, attestation: "none" } as const;
	const [a, b] = [await authenticator.register(input), await authenticator.register(input)];
	assert.notDeepEqual(a.credentialId, b.credentialId);
	assert.notDeepEqual(a.publicKey, b.publicKey);
});

test("attestation none writes fmt none and an empty attStmt (section 8.7)", async () => {
	const { registered } = register({ algorithm: "ES256", kind: "synced" }, { attestation: "none" });
	const registration = await registered;
	const parsed = parseAttestationObject(registration.attestationObject, 1024);
	assert.equal(parsed.fmt, "none");
	assert.equal(parsed.attStmt.size, 0);
	assert.deepEqual(parsed.authData, registration.authenticatorData);
});

test("attestation packed-self signs authData and the client data hash with the credential key and has no x5c (section 8.2)", async () => {
	for (const algorithm of ["ES256", "Ed25519"] as const) {
		const { registered } = register({ algorithm, kind: "device-bound" }, { attestation: "packed-self" });
		const registration = await registered;
		const parsed = parseAttestationObject(registration.attestationObject, 1024);
		assert.equal(parsed.fmt, "packed");
		assert.deepEqual([...parsed.attStmt.keys()].sort(), ["alg", "sig"]);
		assert.equal(parsed.attStmt.get("alg"), registration.algorithm);
		const sig = parsed.attStmt.get("sig");
		assert.ok(sig instanceof Uint8Array);
		const signed = concat(registration.authenticatorData, await sha256(registration.clientDataJSON));
		assert.equal(await verifyCoseSignature(registration.publicKey, signed, sig), true, algorithm);
		assert.equal(await verifyCoseSignature(registration.publicKey, concat(signed, Uint8Array.of(0)), sig), false);
	}
});

test("an unknown attestation format is refused before a key is made", async () => {
	const { registered } = register({ algorithm: "ES256", kind: "synced" }, { attestation: "tpm" as "none" });
	await assert.rejects(registered, /attestation must be/);
});

test("clientDataJSON carries type, challenge, origin and crossOrigin, in that order (section 5.8.1.1)", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	const registration = await registered;
	assert.equal(
		decoder.decode(registration.clientDataJSON),
		`{"type":"webauthn.create","challenge":"${toBase64url(challenge)}","origin":"${ORIGIN}","crossOrigin":false}`,
	);
	const assertion = await authenticator.authenticate(ceremony);
	assert.equal(
		decoder.decode(assertion.clientDataJSON),
		`{"type":"webauthn.get","challenge":"${toBase64url(challenge)}","origin":"${ORIGIN}","crossOrigin":false}`,
	);
});

test("crossOrigin and topOrigin reach clientDataJSON when asked for", async () => {
	const { registered } = register({ algorithm: "ES256", kind: "synced" }, { crossOrigin: true, topOrigin: "https://embedder.example.org" });
	const data = clientData((await registered).clientDataJSON);
	assert.equal(data.crossOrigin, true);
	assert.equal(data.topOrigin, "https://embedder.example.org");
});

test("the origin is written as given, so a test can send the output of a client on another site", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	await registered;
	const origin = "https://example.com.attacker.invalid";
	const assertion = await authenticator.authenticate({ ...ceremony, origin });
	assert.equal(clientData(assertion.clientDataJSON).origin, origin);
	const publicKey = (await authenticator.register({ ...ceremony, rpId: "other.example.com", origin, userHandle, attestation: "none" }))
		.publicKey;
	assert.ok(publicKey.length > 0);
});

test("an authenticator that ignores scope is modelled by rpIdHashOf: it hashes another RP ID and still signs", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	const registration = await registered;
	const assertion = await authenticator.authenticate({ ...ceremony, tamper: { rpIdHashOf: "login.example.org" } });
	assert.deepEqual(parseAuthenticatorData(assertion.authenticatorData).rpIdHash, await sha256(encoder.encode("login.example.org")));
	assert.equal(
		await verifyCoseSignature(registration.publicKey, await signedBy(assertion), assertion.signature),
		true,
		"the signature is valid; only the hash is wrong",
	);
	const registered2 = await authenticator.register({
		...ceremony,
		userHandle,
		attestation: "none",
		rpId: "example.net",
		tamper: { rpIdHashOf: "example.org" },
	});
	assert.deepEqual(parseAuthenticatorData(registered2.authenticatorData).rpIdHash, await sha256(encoder.encode("example.org")));
});

test("tamper changes the clientDataJSON type, the flags byte and the signCount, and the signature covers the change", async () => {
	const { authenticator, registered } = register({ algorithm: "Ed25519", kind: "device-bound" });
	const registration = await registered;
	const assertion = await authenticator.authenticate({
		...ceremony,
		tamper: { type: "webauthn.create", flags: FLAG.UP | FLAG.UV | FLAG.BS, signCount: 77 },
	});
	assert.equal(clientData(assertion.clientDataJSON).type, "webauthn.create");
	const parsed = parseAuthenticatorData(assertion.authenticatorData);
	assert.equal(parsed.flags.value, FLAG.UP | FLAG.UV | FLAG.BS);
	assert.equal(parsed.signCount, 77);
	assert.equal(await verifyCoseSignature(registration.publicKey, await signedBy(assertion), assertion.signature), true);
	const created = await authenticator.register({
		...ceremony,
		userHandle,
		attestation: "none",
		tamper: { type: "webauthn.get", flags: FLAG.AT, signCount: 3 },
	});
	assert.equal(clientData(created.clientDataJSON).type, "webauthn.get");
	assert.equal(parseAuthenticatorData(created.authenticatorData).flags.value, FLAG.AT);
	assert.equal(parseAuthenticatorData(created.authenticatorData).signCount, 3);
});

test("extension outputs set ED and follow the other data", async () => {
	const extensions = new Map<string, CborValue>([["credProtect", 3]]);
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" }, { extensions });
	const registration = await registered;
	const parsedRegistration = parseAuthenticatorData(registration.authenticatorData);
	assert.equal(parsedRegistration.flags.ed, true);
	assert.deepEqual(parsedRegistration.extensions, extensions);
	assert.deepEqual(parsedRegistration.attestedCredentialData?.publicKey, registration.publicKey);
	const parsedAssertion = parseAuthenticatorData((await authenticator.authenticate({ ...ceremony, extensions })).authenticatorData);
	assert.equal(parsedAssertion.flags.ed, true);
	assert.deepEqual(parsedAssertion.extensions, extensions);
});

test("assertions verify with the registered COSE key, and fail for another key, another challenge or a changed byte", async () => {
	for (const algorithm of ["ES256", "Ed25519"] as const) {
		const { authenticator, registered } = register({ algorithm, kind: "device-bound" });
		const registration = await registered;
		const stranger = await register({ algorithm, kind: "device-bound" }).registered;
		const assertion = await authenticator.authenticate(ceremony);
		const signed = await signedBy(assertion);
		assert.equal(await verifyCoseSignature(registration.publicKey, signed, assertion.signature), true, algorithm);
		assert.equal(await verifyCoseSignature(stranger.publicKey, signed, assertion.signature), false, `${algorithm} other key`);
		const tampered = signed.slice();
		tampered[0] = (tampered[0] ?? 0) ^ 1;
		assert.equal(await verifyCoseSignature(registration.publicKey, tampered, assertion.signature), false, `${algorithm} changed rpIdHash`);
		const other = await authenticator.authenticate({ ...ceremony, challenge: new Uint8Array(32).fill(1) });
		assert.equal(
			await verifyCoseSignature(registration.publicKey, await signedBy(other), assertion.signature),
			false,
			`${algorithm} signature from another challenge`,
		);
	}
});

test("an ES256 assertion signature is DER, and node:crypto verifies the COSE key's SPKI the same way", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	const registration = await registered;
	const assertion = await authenticator.authenticate(ceremony);
	assert.equal(assertion.signature[0], 0x30);
	const publicKey = createPublicKey({ key: Buffer.from(fromBase64url(registration.json.response.publicKey)), format: "der", type: "spki" });
	assert.equal(nodeVerify("sha256", await signedBy(assertion), publicKey, assertion.signature), true);
});

test("Ed25519 assertion signatures are 64 bytes and verify under node:crypto", async () => {
	const { authenticator, registered } = register({ algorithm: "Ed25519", kind: "synced" });
	const registration = await registered;
	const assertion = await authenticator.authenticate(ceremony);
	assert.equal(assertion.signature.length, 64);
	const publicKey = createPublicKey({ key: Buffer.from(fromBase64url(registration.json.response.publicKey)), format: "der", type: "spki" });
	assert.equal(nodeVerify(null, await signedBy(assertion), publicKey, assertion.signature), true);
});

test("the JSON a browser sends is base64url of the same bytes, with the id, transports and public key", async () => {
	for (const kind of ["synced", "device-bound"] as const) {
		const { authenticator, registered } = register({ algorithm: "ES256", kind });
		const registration: Registration = await registered;
		const json = registration.json;
		const id = toBase64url(registration.credentialId);
		assert.equal(json.id, id);
		assert.equal(json.rawId, id);
		assert.equal(json.type, "public-key");
		assert.equal(json.authenticatorAttachment, kind === "synced" ? "platform" : "cross-platform");
		assert.deepEqual(json.clientExtensionResults, {});
		assert.deepEqual(fromBase64url(json.response.clientDataJSON), registration.clientDataJSON);
		assert.deepEqual(fromBase64url(json.response.attestationObject), registration.attestationObject);
		assert.deepEqual(fromBase64url(json.response.authenticatorData), registration.authenticatorData);
		assert.deepEqual(json.response.transports, kind === "synced" ? ["hybrid", "internal"] : ["usb"]);
		assert.equal(json.response.publicKeyAlgorithm, -7);
		const spki = await crypto.subtle.importKey(
			"spki",
			fromBase64url(json.response.publicKey),
			{ name: "ECDSA", namedCurve: "P-256" },
			true,
			["verify"],
		);
		const fromCose = (await importCoseKey(registration.publicKey)).key;
		assert.deepEqual(
			new Uint8Array(await crypto.subtle.exportKey("raw", spki)),
			new Uint8Array(await crypto.subtle.exportKey("raw", fromCose)),
		);
		const assertion = await authenticator.authenticate(ceremony);
		assert.equal(assertion.json.id, id);
		assert.equal(assertion.json.rawId, id);
		assert.deepEqual(fromBase64url(assertion.json.response.signature), assertion.signature);
		assert.deepEqual(fromBase64url(assertion.json.response.userHandle), userHandle);
		assert.deepEqual(fromBase64url(assertion.json.response.clientDataJSON), assertion.clientDataJSON);
		assert.deepEqual(fromBase64url(assertion.json.response.authenticatorData), assertion.authenticatorData);
	}
});

test("returned byte arrays are copies: changing them does not change the stored credential", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	const registration = await registered;
	registration.credentialId.fill(0);
	const assertion = await authenticator.authenticate(ceremony);
	assert.notDeepEqual(assertion.credentialId, registration.credentialId);
	assertion.userHandle.fill(0);
	assert.deepEqual((await authenticator.authenticate(ceremony)).userHandle, userHandle);
});

test("serializeClientData writes members in the fixed order and escapes as CCDToString does", () => {
	const plain = serializeClientData({ type: "webauthn.get", challenge: Uint8Array.of(251, 255), origin: "https://example.com" });
	assert.equal(decoder.decode(plain), '{"type":"webauthn.get","challenge":"-_8","origin":"https://example.com","crossOrigin":false}');
	const top = serializeClientData({
		type: "webauthn.get",
		challenge: new Uint8Array(0),
		origin: "https://a.example.com",
		crossOrigin: true,
		topOrigin: "https://example.com",
	});
	assert.equal(
		decoder.decode(top),
		'{"type":"webauthn.get","challenge":"","origin":"https://a.example.com","crossOrigin":true,"topOrigin":"https://example.com"}',
	);
	const escaped = serializeClientData({ type: 'a"b\\c\u0000\u001f\u007f\u2028\u{1f600}\ud800', challenge: new Uint8Array(0), origin: "x" });
	assert.equal(
		decoder.decode(escaped),
		'{"type":"a\\"b\\\\c\\u0000\\u001f\u007f\u2028\u{1f600}\\ud800","challenge":"","origin":"x","crossOrigin":false}',
	);
});

test("property: serializeClientData is valid JSON whose members read back, for any text origin without lone surrogates", async () => {
	await fc.assert(
		fc.property(fc.string({ unit: "binary" }), fc.uint8Array({ maxLength: 40 }), fc.boolean(), (origin, challengeBytes, crossOrigin) => {
			const bytes = serializeClientData({ type: "webauthn.get", challenge: new Uint8Array(challengeBytes), origin, crossOrigin });
			const text = decoder.decode(bytes);
			const parsed = JSON.parse(text) as Record<string, unknown>;
			assert.deepEqual(Object.keys(parsed), ["type", "challenge", "origin", "crossOrigin"]);
			assert.equal(
				parsed.origin,
				origin.isWellFormed() ? origin : origin.toWellFormed(),
				"a lone surrogate is written as \\uXXXX, which JSON.parse reads back as itself",
			);
			assert.deepEqual(fromBase64url(parsed.challenge as string), new Uint8Array(challengeBytes));
		}),
		{ numRuns: 500 },
	);
});

test("base64url has no padding, and decoding refuses everything but the canonical text", () => {
	assert.equal(toBase64url(Uint8Array.of(251, 255)), "-_8");
	assert.equal(toBase64url(Uint8Array.of(1)), "AQ");
	assert.equal(toBase64url(new Uint8Array(0)), "");
	assert.deepEqual(fromBase64url(""), new Uint8Array(0));
	assert.deepEqual(fromBase64url("-_8"), Uint8Array.of(251, 255));
	for (const text of ["AQ==", "AQ=", "+/8", "-_8=", "A", "AB", "A Q", "AQ\n", " AQ", "AQ.", "\u00e9", "AAAAA"]) {
		assert.throws(() => fromBase64url(text), SyntaxError, JSON.stringify(text));
	}
	assert.deepEqual(fromBase64url("AA"), Uint8Array.of(0));
});

test("property: base64url round-trips and matches node's encoding", async () => {
	await fc.assert(
		fc.property(fc.uint8Array({ maxLength: 100 }), (input) => {
			const bytes = new Uint8Array(input);
			const text = toBase64url(bytes);
			assert.equal(text, Buffer.from(bytes).toString("base64url"));
			assert.deepEqual(fromBase64url(text), bytes);
		}),
		{ numRuns: 500 },
	);
});

test("property: base64url text that decodes is the canonical encoding of what it decodes to", async () => {
	await fc.assert(
		fc.property(
			fc.string({ unit: fc.constantFrom(..."ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ \n"), maxLength: 12 }),
			(text) => {
				try {
					assert.equal(toBase64url(fromBase64url(text)), text);
				} catch (error) {
					assert.ok(error instanceof SyntaxError || error instanceof Error);
				}
			},
		),
		{ numRuns: 1000 },
	);
});

test("sha256, concat and equalBytes", async () => {
	const input = encoder.encode("example.com");
	assert.equal((await sha256(input)).toHex(), createHash("sha256").update(input).digest("hex"));
	assert.deepEqual(concat(), new Uint8Array(0));
	assert.deepEqual(concat(Uint8Array.of(1), new Uint8Array(0), Uint8Array.of(2, 3)), Uint8Array.of(1, 2, 3));
	assert.equal(equalBytes(Uint8Array.of(1, 2), Uint8Array.of(1, 2)), true);
	assert.equal(equalBytes(Uint8Array.of(1, 2), Uint8Array.of(1, 3)), false);
	assert.equal(equalBytes(Uint8Array.of(1, 2), Uint8Array.of(1)), false);
	assert.equal(equalBytes(new Uint8Array(0), new Uint8Array(0)), true);
});

// WebAuthn Level 3 section 6.5.5: the example Ecdsa-Sig-Value.
const sectionExample = hex(
	"30 43 02 21 00 89 90 95 04 e1 4f 1e 29 db a8 15 8f a7 c3 87 e8 88 ff be 07 d8 24 bb 21 43 20 55 06 ab 15 9c 3e 02 1e 56 55 4f b5 81 9b 12 84 5e 85 be 2f 78 37 1c f3 cb 95 e3 87 f4 51 cb 36 2b 94 78 d1 83 d2",
);

test("ecdsaDerToRaw converts the section 6.5.5 example: the 33-byte r loses its sign byte and the 30-byte s is padded to 32", () => {
	const raw = ecdsaDerToRaw(sectionExample, 32);
	assert.equal(raw.length, 64);
	assert.equal(raw.subarray(0, 32).toHex(), "8990950 4e14f1e29dba8158fa7c387e888ffbe07d824bb21432055 06ab159c3e".replaceAll(" ", ""));
	assert.equal(raw.subarray(32, 64).toHex(), "0000".concat("56554fb5819b12845e85be2f78371cf3cb95e387f451cb362b9478d183d2"));
});

test("ecdsaDerToRaw refuses anything that is not a minimal DER SEQUENCE of two positive INTEGERs that fit", () => {
	const refused: [string, string][] = [
		["", "empty"],
		["30", "no length"],
		["31 06 02 01 01 02 01 01", "wrong SEQUENCE tag"],
		["30 06 02 01 01 02 01", "length does not match"],
		["30 07 02 01 01 02 01 01", "length does not match, too long"],
		["30 05 02 01 01 02 01 01", "length shorter than the body"],
		["30 81 06 02 01 01 02 01 01", "long-form length"],
		["30 06 03 01 01 02 01 01", "first member is not an INTEGER"],
		["30 06 02 01 01 03 01 01", "second member is not an INTEGER"],
		["30 06 02 00 02 01 01 00", "INTEGER of zero length"],
		["30 06 02 01 80 02 01 01", "negative r"],
		["30 06 02 01 01 02 01 ff", "negative s"],
		["30 07 02 02 00 01 02 01 01", "r with a redundant leading zero"],
		["30 08 02 01 01 02 03 00 00 01", "s with redundant leading zeros"],
		[`30 26 02 21 01${"00".repeat(32)} 02 01 01`, "r of 33 significant bytes"],
		["30 06 02 04 01 01 02 01", "INTEGER runs past the end"],
		["30 09 02 01 01 02 01 01 05 00 00", "bytes after the two INTEGERs"],
	];
	for (const [text, why] of refused) assert.throws(() => ecdsaDerToRaw(hex(text), 32), /ECDSA signature/, why);
	const small = ecdsaDerToRaw(hex("30 06 02 01 01 02 01 02"), 32);
	assert.deepEqual([small[31], small[63]], [1, 2], "the smallest values are accepted and padded");
	assert.deepEqual(
		ecdsaDerToRaw(hex("30 08 02 02 00 80 02 02 00 ff"), 1),
		Uint8Array.of(0x80, 0xff),
		"a leading zero is required when the high bit is set",
	);
});

function derInteger(bytes: Bytes): Bytes {
	let start = 0;
	while (start < bytes.length - 1 && bytes[start] === 0) start++;
	const trimmed = bytes.subarray(start);
	const body = ((trimmed[0] ?? 0) & 0x80) !== 0 ? concat(Uint8Array.of(0), trimmed) : concat(trimmed);
	return concat(Uint8Array.of(0x02, body.length), body);
}

test("property: any r and s up to 32 bytes round-trip through an independent DER encoder", async () => {
	await fc.assert(
		fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.uint8Array({ minLength: 32, maxLength: 32 }), (r, s) => {
			const body = concat(derInteger(new Uint8Array(r)), derInteger(new Uint8Array(s)));
			const der = concat(Uint8Array.of(0x30, body.length), body);
			assert.deepEqual(ecdsaDerToRaw(der, 32), concat(new Uint8Array(r), new Uint8Array(s)));
		}),
		{ numRuns: 500 },
	);
});

test("property: random bytes are either refused or give exactly size * 2 bytes", async () => {
	await fc.assert(
		fc.property(fc.uint8Array({ maxLength: 80 }), (garbage) => {
			try {
				assert.equal(ecdsaDerToRaw(new Uint8Array(garbage), 32).length, 64);
			} catch (error) {
				assert.ok(error instanceof Error && /ECDSA signature/.test(error.message), String(error));
			}
		}),
		{ numRuns: 3000 },
	);
});

test("every ES256 signature the authenticator makes has a minimal DER form that converts back", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "device-bound" });
	const registration = await registered;
	for (let i = 0; i < 40; i++) {
		const assertion = await authenticator.authenticate(ceremony);
		assert.equal(ecdsaDerToRaw(assertion.signature, 32).length, 64);
		assert.equal(await verifyCoseSignature(registration.publicKey, await signedBy(assertion), assertion.signature), true);
	}
});

async function coseKey(entries: [number, CborValue][]): Promise<Bytes> {
	return encodeCbor(new Map(entries));
}

test("importCoseKey accepts the two shapes of section 5.8.5 and returns a verify-only key", async () => {
	const es = await es256KeyPair();
	const rawEs = new Uint8Array(await crypto.subtle.exportKey("raw", es.publicKey));
	const imported = await importCoseKey(
		await coseKey([
			[1, 2],
			[3, -7],
			[-1, 1],
			[-2, rawEs.slice(1, 33)],
			[-3, rawEs.slice(33)],
		]),
	);
	assert.equal(imported.alg, -7);
	assert.deepEqual(imported.key.usages, ["verify"]);
	const ed = await ed25519KeyPair();
	const importedEd = await importCoseKey(
		await coseKey([
			[1, 1],
			[3, -8],
			[-1, 6],
			[-2, new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey))],
		]),
	);
	assert.equal(importedEd.alg, -8);
});

test("importCoseKey refuses keys whose type, curve and algorithm do not agree (RFC 9053 section 7.1)", async () => {
	const x = new Uint8Array(32).fill(1);
	const y = new Uint8Array(32).fill(2);
	const refused: [string, [number, CborValue][]][] = [
		[
			"ES256 with kty OKP",
			[
				[1, 1],
				[3, -7],
				[-1, 1],
				[-2, x],
				[-3, y],
			],
		],
		[
			"ES256 with crv P-384",
			[
				[1, 2],
				[3, -7],
				[-1, 2],
				[-2, x],
				[-3, y],
			],
		],
		[
			"ES256 with crv Ed25519",
			[
				[1, 2],
				[3, -7],
				[-1, 6],
				[-2, x],
				[-3, y],
			],
		],
		[
			"EdDSA with kty EC2",
			[
				[1, 2],
				[3, -8],
				[-1, 6],
				[-2, x],
			],
		],
		[
			"EdDSA with crv P-256",
			[
				[1, 1],
				[3, -8],
				[-1, 1],
				[-2, x],
			],
		],
		[
			"EdDSA with crv Ed448",
			[
				[1, 1],
				[3, -8],
				[-1, 7],
				[-2, x],
			],
		],
		[
			"Ed25519 fully-specified alg -19",
			[
				[1, 1],
				[3, -19],
				[-1, 6],
				[-2, x],
			],
		],
		[
			"RS256",
			[
				[1, 3],
				[3, -257],
				[-1, x],
				[-2, Uint8Array.of(1, 0, 1)],
			],
		],
		[
			"no alg",
			[
				[1, 2],
				[-1, 1],
				[-2, x],
				[-3, y],
			],
		],
		[
			"alg as text",
			[
				[1, 2],
				[3, "ES256"],
				[-1, 1],
				[-2, x],
				[-3, y],
			],
		],
		[
			"no kty",
			[
				[3, -7],
				[-1, 1],
				[-2, x],
				[-3, y],
			],
		],
		[
			"no crv",
			[
				[1, 2],
				[3, -7],
				[-2, x],
				[-3, y],
			],
		],
		[
			"ES256 without y (compressed form)",
			[
				[1, 2],
				[3, -7],
				[-1, 1],
				[-2, x],
			],
		],
		[
			"ES256 with a 31-byte x",
			[
				[1, 2],
				[3, -7],
				[-1, 1],
				[-2, x.slice(1)],
				[-3, y],
			],
		],
		[
			"ES256 with a 33-byte y",
			[
				[1, 2],
				[3, -7],
				[-1, 1],
				[-2, x],
				[-3, new Uint8Array(33)],
			],
		],
		[
			"ES256 with x as an integer",
			[
				[1, 2],
				[3, -7],
				[-1, 1],
				[-2, 5],
				[-3, y],
			],
		],
		[
			"EdDSA without x",
			[
				[1, 1],
				[3, -8],
				[-1, 6],
			],
		],
		[
			"EdDSA with a 31-byte x",
			[
				[1, 1],
				[3, -8],
				[-1, 6],
				[-2, x.slice(1)],
			],
		],
		[
			"EdDSA with a 33-byte x",
			[
				[1, 1],
				[3, -8],
				[-1, 6],
				[-2, new Uint8Array(33)],
			],
		],
	];
	for (const [why, entries] of refused) await assert.rejects(importCoseKey(await coseKey(entries)), /COSE key/, why);
});

test("importCoseKey refuses a point that is not on the curve, a non-map and non-canonical CBOR", async () => {
	const offCurve = await coseKey([
		[1, 2],
		[3, -7],
		[-1, 1],
		[-2, new Uint8Array(32).fill(1)],
		[-3, new Uint8Array(32).fill(2)],
	]);
	await assert.rejects(importCoseKey(offCurve), "WebAuthn section 5.8.5: the point must be on the curve");
	await assert.rejects(importCoseKey(encodeCbor([1, 2])), /not a CBOR map/);
	await assert.rejects(importCoseKey(hex("a1 01 1801")), CborError);
	await assert.rejects(importCoseKey(concat(await coseKey([[1, 1]]), Uint8Array.of(0))), CborError);
	await assert.rejects(importCoseKey(new Uint8Array(0)), CborError);
	await assert.rejects(importCoseKey(new Uint8Array(3000)), CborError);
});

test("verifyCoseSignature returns false for a signature of the wrong form instead of throwing", async () => {
	const { authenticator, registered } = register({ algorithm: "ES256", kind: "synced" });
	const registration = await registered;
	const assertion = await authenticator.authenticate(ceremony);
	const signed = await signedBy(assertion);
	const raw = ecdsaDerToRaw(assertion.signature, 32);
	assert.equal(
		await verifyCoseSignature(registration.publicKey, signed, raw),
		false,
		"an r || s signature is not what WebAuthn sends for ES256 (section 6.5.5)",
	);
	assert.equal(await verifyCoseSignature(registration.publicKey, signed, concat(assertion.signature, Uint8Array.of(0))), false);
	assert.equal(await verifyCoseSignature(registration.publicKey, signed, assertion.signature.subarray(0, 20)), false);
	assert.equal(await verifyCoseSignature(registration.publicKey, signed, new Uint8Array(0)), false);
	const ed = register({ algorithm: "Ed25519", kind: "synced" });
	const edRegistration = await ed.registered;
	const edAssertion = await ed.authenticator.authenticate(ceremony);
	assert.equal(
		await verifyCoseSignature(edRegistration.publicKey, await signedBy(edAssertion), edAssertion.signature.subarray(0, 63)),
		false,
	);
	assert.equal(await verifyCoseSignature(edRegistration.publicKey, await signedBy(edAssertion), new Uint8Array(0)), false);
});
