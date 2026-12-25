import assert from "node:assert/strict";
import { test } from "node:test";
import * as fc from "fast-check";
import { type Bytes, CborError, type CborErrorCode, type CborValue, decodeCbor, decodeCborPrefix, encodeCbor, MAX_DEPTH } from "./cbor.ts";

const LIMITS = { maxBytes: 4096 };

function hex(text: string): Bytes {
	return Uint8Array.fromHex(text.replaceAll(" ", ""));
}

function toHex(bytes: Uint8Array): string {
	return bytes.toHex();
}

function refusal(input: string | Uint8Array, code: CborErrorCode, offset?: number, limits = LIMITS): void {
	const bytes = typeof input === "string" ? hex(input) : input;
	assert.throws(
		() => decodeCbor(bytes, limits),
		(error: unknown) => {
			assert.ok(error instanceof CborError, `expected a CborError, got ${String(error)}`);
			assert.equal(error.code, code, `expected code ${code}, got ${error.code}: ${error.message}`);
			if (offset !== undefined) assert.equal(error.offset, offset, `offset of ${error.message}`);
			return true;
		},
	);
}

// RFC 8949 Appendix A, Table 6, the rows this decoder accepts, as [hex, value].
const appendixA: [string, CborValue][] = [
	["00", 0],
	["01", 1],
	["0a", 10],
	["17", 23],
	["1818", 24],
	["1819", 25],
	["1864", 100],
	["1903e8", 1000],
	["1a000f4240", 1000000],
	["1b000000e8d4a51000", 1000000000000],
	["20", -1],
	["29", -10],
	["3863", -100],
	["3903e7", -1000],
	["f4", false],
	["f5", true],
	["f6", null],
	["f7", undefined],
	["40", new Uint8Array(0)],
	["4401020304", Uint8Array.of(1, 2, 3, 4)],
	["60", ""],
	["6161", "a"],
	["6449455446", "IETF"],
	["62225c", '"\\'],
	["62c3bc", "\u00fc"],
	["63e6b0b4", "\u6c34"],
	["64f0908591", "\ud800\udd51"],
	["80", []],
	["83010203", [1, 2, 3]],
	["8301820203820405", [1, [2, 3], [4, 5]]],
	["98190102030405060708090a0b0c0d0e0f101112131415161718181819", Array.from({ length: 25 }, (_, i) => i + 1)],
	["a0", new Map()],
	[
		"a201020304",
		new Map([
			[1, 2],
			[3, 4],
		]),
	],
	[
		"a26161016162820203",
		new Map<string, CborValue>([
			["a", 1],
			["b", [2, 3]],
		]),
	],
	["826161a161626163", ["a", new Map([["b", "c"]])]],
	[
		"a56161614161626142616361436164614461656145",
		new Map([
			["a", "A"],
			["b", "B"],
			["c", "C"],
			["d", "D"],
			["e", "E"],
		]),
	],
];

test("the RFC 8949 Appendix A examples decode to their values and encode back to the same bytes", () => {
	for (const [encoded, value] of appendixA) {
		assert.deepEqual(decodeCbor(hex(encoded), LIMITS), value, `decoding ${encoded}`);
		assert.equal(toHex(encodeCbor(value)), encoded, `encoding ${encoded}`);
	}
});

test("the COSE key of WebAuthn Level 3 section 6.5.1.1 decodes, and encodes back to the same bytes", () => {
	const key =
		"a5010203262001215820 65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d 225820 1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c";
	const map = decodeCbor(hex(key), LIMITS);
	assert.ok(map instanceof Map);
	assert.deepEqual([...map.keys()], [1, 3, -1, -2, -3]);
	assert.equal(map.get(3), -7);
	assert.equal(toHex(encodeCbor(map)), key.replaceAll(" ", ""));
});

test("integers are accepted at every head-size boundary and refused one byte longer", () => {
	const accepted: [string, number][] = [
		["17", 23],
		["1818", 24],
		["18ff", 255],
		["190100", 256],
		["19ffff", 65535],
		["1a00010000", 65536],
		["1affffffff", 4294967295],
		["1b0000000100000000", 4294967296],
		["1b001fffffffffffff", Number.MAX_SAFE_INTEGER],
		["37", -24],
		["3818", -25],
		["38ff", -256],
		["390100", -257],
		["39ffff", -65536],
		["3a00010000", -65537],
		["3affffffff", -4294967296],
		["3b0000000100000000", -4294967297],
		["3b001ffffffffffffe", Number.MIN_SAFE_INTEGER],
	];
	for (const [encoded, value] of accepted) assert.equal(decodeCbor(hex(encoded), LIMITS), value, encoded);
	const wasteful = [
		"1800",
		"1817",
		"180a",
		"19 0000",
		"19 00ff",
		"1a 00000000",
		"1a 0000ffff",
		"1b 0000000000000000",
		"1b 00000000ffffffff",
		"3800",
		"3817",
		"39 00ff",
		"3a 0000ffff",
	];
	for (const encoded of wasteful) refusal(encoded, "non_canonical", 0);
});

test("a length that is not in the shortest form is refused for byte strings, text strings, arrays and maps", () => {
	for (const encoded of ["5800", "5900 00", "7800", "7900 00", "9800", "9900 00", "b800", "b900 00", `5817${"00".repeat(23)}`]) {
		refusal(encoded, "non_canonical", 0);
	}
	const shortest = decodeCbor(hex(`5818${"00".repeat(24)}`), LIMITS);
	assert.deepEqual(shortest, new Uint8Array(24), "a length of 24 is the first that needs the extra byte");
});

test("integers outside the safe range are refused", () => {
	refusal("1b0020000000000000", "integer_range", 0);
	refusal("1bffffffffffffffff", "integer_range", 0);
	refusal("3b001fffffffffffff", "integer_range", 0);
	refusal("3bffffffffffffffff", "integer_range", 0);
});

test("indefinite lengths are refused for every major type that allows them", () => {
	for (const encoded of [
		"5f42010243030405ff",
		"7f657374726561646d696e67ff",
		"9fff",
		"9f018202039f0405ffff",
		"bf6161 01 ff",
		"5f",
		"7f",
		"9f",
		"bf",
	]) {
		refusal(encoded, "indefinite_length", 0);
	}
});

test("a break code with nothing open, and an indefinite head on a major type that has none, are malformed", () => {
	refusal("ff", "malformed", 0);
	refusal("81ff", "malformed", 1);
	refusal("1f", "malformed", 0);
	refusal("3f", "malformed", 0);
	refusal("df", "malformed", 0);
});

test("reserved additional information 28, 29 and 30 is malformed for every major type", () => {
	for (let major = 0; major < 8; major++) {
		for (const info of [28, 29, 30]) refusal(Uint8Array.of((major << 5) | info), "malformed", 0);
	}
});

test("tags are refused, including those in the RFC 8949 Appendix A table", () => {
	for (const encoded of [
		"c249010000000000000000",
		"c074323031332d30332d32315432303a30343a30305a",
		"c11a514b67b0",
		"d74401020304",
		"d818456449455446",
		"c0 00",
		"d8ff 00",
	]) {
		refusal(encoded, "tag", 0);
	}
});

test("floating-point values of every width are refused", () => {
	for (const encoded of ["f90000", "f93c00", "f97e00", "fa47c35000", "fa7fc00000", "fb3ff199999999999a", "fb7ff8000000000000"]) {
		refusal(encoded, "float", 0);
	}
});

test("simple values other than false, true, null and undefined are refused", () => {
	for (const encoded of ["e0", "ef", "f0", "f3", "f8ff", "f820", "f8 ff"]) refusal(encoded, "simple_value", 0);
	// RFC 8949 section 3.3: a one-byte simple value below 32 is not well-formed.
	for (const encoded of ["f800", "f814", "f817", "f818", "f81f"]) refusal(encoded, "malformed", 0);
});

test("truncated input is refused wherever it ends", () => {
	for (const encoded of [
		"",
		"18",
		"19 00",
		"1a 000000",
		"1b 00000000000000",
		"44 010203",
		"62 61",
		"83 01 02",
		"a1 01",
		"a2 01 02 03",
		"a1 6161",
	]) {
		refusal(encoded, "truncated");
	}
});

test("a huge declared length is refused without allocating it", () => {
	refusal("5bffffffffffffffff", "truncated", 0);
	refusal("7a ffffffff 00", "truncated", 0);
	refusal("9bffffffffffffffff", "truncated", 0);
	refusal("ba ffffffff 00", "truncated", 0);
});

test("trailing bytes after the item are refused, and decodeCborPrefix says where the item ends", () => {
	refusal("0000", "trailing_bytes", 1);
	refusal("83010203 00", "trailing_bytes", 4);
	const prefix = decodeCborPrefix(hex("a1 6161 01 deadbeef"), LIMITS);
	assert.deepEqual(prefix.value, new Map([["a", 1]]));
	assert.equal(prefix.length, 4);
	assert.throws(() => decodeCborPrefix(new Uint8Array(0), LIMITS), CborError);
});

test("duplicate map keys are refused, as integers and as text", () => {
	refusal("a2 01 01 01 02", "duplicate_key", 3);
	refusal("a2 6161 01 6161 02", "duplicate_key", 4);
	refusal("a2 20 01 20 02", "duplicate_key", 3);
});

test("map keys out of the CTAP2 order are refused: major type, then length, then bytes", () => {
	refusal("a2 02 00 01 00", "unsorted_keys", 3);
	refusal("a2 20 00 01 00", "unsorted_keys", 3);
	refusal("a2 6162 00 6161 00", "unsorted_keys", 4);
	refusal("a2 626161 00 6162 00", "unsorted_keys", 5);
	refusal("a2 6161 00 01 00", "unsorted_keys", 4);
	refusal("a2 1818 00 17 00", "unsorted_keys", 4);
	// Valid order: unsigned, negative, text; shorter before longer; then bytes.
	const sorted = decodeCbor(hex("a6 01 00 17 00 1818 00 20 00 6162 00 626161 00"), LIMITS);
	assert.ok(sorted instanceof Map);
	assert.deepEqual([...sorted.keys()], [1, 23, 24, -1, "b", "aa"]);
});

test("map keys that are not integers or text strings are refused", () => {
	refusal("a1 80 00", "unsupported_key", 1);
	refusal("a1 f4 00", "unsupported_key", 1);
	refusal("a1 4101 00", "unsupported_key", 1);
	refusal("a1 a0 00", "unsupported_key", 1);
});

test("nesting is allowed to four levels of arrays and maps and refused at five", () => {
	assert.deepEqual(decodeCbor(hex("81818181 00"), LIMITS), [[[[0]]]]);
	assert.deepEqual(decodeCbor(hex("a1 01 a1 01 81 81 00"), LIMITS), new Map([[1, new Map([[1, [[0]]]])]]));
	refusal("81818181 81 00", "too_deep", 4);
	refusal("a1 01 a1 01 a1 01 a1 01 a0", "too_deep", 8);
	refusal("81 a1 01 81 a1 01 80", "too_deep", 6);
	assert.equal(MAX_DEPTH, 4);
});

test("a hundred thousand nested arrays are refused at the fifth, without recursion", () => {
	refusal(new Uint8Array(100_000).fill(0x81), "too_deep", 4, { maxBytes: 100_000 });
});

test("text strings must be valid UTF-8, and a byte order mark is kept", () => {
	for (const encoded of ["62c328", "6180", "62c080", "63eda080", "63f4908080", "64f0808080", "61ff"]) refusal(encoded, "bad_utf8", 0);
	assert.equal(decodeCbor(hex("63efbbbf"), LIMITS), "\ufeff");
});

test("the input is bounded by maxBytes, which is required to be a positive whole number", () => {
	refusal("83010203", "too_large", 0, { maxBytes: 3 });
	assert.deepEqual(decodeCbor(hex("83010203"), { maxBytes: 4 }), [1, 2, 3]);
	for (const maxBytes of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
		assert.throws(
			() => decodeCbor(hex("00"), { maxBytes }),
			(error: unknown) => error instanceof CborError && error.code === "bad_option",
		);
		assert.throws(
			() => decodeCborPrefix(hex("00"), { maxBytes }),
			(error: unknown) => error instanceof CborError && error.code === "bad_option",
		);
	}
});

test("decoded byte strings are copies of the input", () => {
	const input = hex("42 0102");
	const decoded = decodeCbor(input, LIMITS);
	assert.ok(decoded instanceof Uint8Array);
	input[1] = 0xff;
	assert.deepEqual(decoded, Uint8Array.of(1, 2));
});

test("a view into a larger buffer decodes as the view", () => {
	const whole = hex("ff ff 83010203 ff");
	assert.deepEqual(decodeCbor(whole.subarray(2, 6), LIMITS), [1, 2, 3]);
});

test("the encoder sorts map keys by the CTAP2 rules whatever the insertion order", () => {
	const map = new Map<number | string, CborValue>([
		["aa", 1],
		["b", 2],
		[-1, 3],
		[24, 4],
		[1, 5],
	]);
	assert.equal(toHex(encodeCbor(map)), "a5" + "01" + "05" + "1818" + "04" + "20" + "03" + "6162" + "02" + "626161" + "01");
});

test("the encoder uses the shortest head at each boundary", () => {
	const cases: [number, string][] = [
		[23, "17"],
		[24, "1818"],
		[255, "18ff"],
		[256, "190100"],
		[65535, "19ffff"],
		[65536, "1a00010000"],
		[4294967295, "1affffffff"],
		[4294967296, "1b0000000100000000"],
		[-24, "37"],
		[-25, "3818"],
		[-256, "38ff"],
		[-257, "390100"],
		[Number.MAX_SAFE_INTEGER, "1b001fffffffffffff"],
		[Number.MIN_SAFE_INTEGER, "3b001ffffffffffffe"],
	];
	for (const [value, encoded] of cases) assert.equal(toHex(encodeCbor(value)), encoded, String(value));
	assert.equal(toHex(encodeCbor("x".repeat(24))), `7818${"78".repeat(24)}`);
	assert.equal(toHex(encodeCbor(new Uint8Array(256))), `590100${"00".repeat(256)}`);
});

test("the encoder refuses values CBOR for WebAuthn cannot carry", () => {
	const code = (value: unknown): string | undefined => {
		try {
			encodeCbor(value as CborValue);
		} catch (error) {
			return error instanceof CborError ? error.code : String(error);
		}
		return undefined;
	};
	for (const value of [1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, -(2 ** 53), 10n, new Date(0), {}, Symbol("x"), () => 0]) {
		assert.ok(["unsupported_value"].includes(code(value) ?? ""), `${String(value)} -> ${code(value)}`);
	}
	assert.equal(code("\ud800"), "unsupported_value");
	assert.equal(code(new Map([[1.5, 1]])), "unsupported_value");
	assert.equal(code(new Map([[true, 1]])), "unsupported_key");
	assert.equal(code([[[[[0]]]]]), "too_deep");
	assert.equal(code([[[[0]]]]), undefined);
	assert.equal(code(new Map([[1, new Map([[1, [[[0]]]]])]])), "too_deep");
});

test("an encoded byte string is a copy of the input", () => {
	const input = Uint8Array.of(1, 2);
	const encoded = encodeCbor(input);
	input[0] = 9;
	assert.equal(toHex(encoded), "420102");
});

const keyArbitrary: fc.Arbitrary<number | string> = fc.oneof(
	fc.integer({ min: -1000, max: 100_000 }),
	fc.string({ unit: "grapheme", maxLength: 6 }),
);

/** Values within the four levels CTAP2 allows. */
function valueArbitrary(levels: number): fc.Arbitrary<CborValue> {
	const leaf: fc.Arbitrary<CborValue> = fc.oneof(
		fc.constantFrom(true, false, null, undefined),
		fc.integer(),
		fc.maxSafeInteger(),
		fc.integer({ min: Number.MIN_SAFE_INTEGER, max: Number.MAX_SAFE_INTEGER }),
		fc.string({ unit: "grapheme", maxLength: 40 }),
		fc.uint8Array({ maxLength: 300 }).map((bytes) => new Uint8Array(bytes)),
	);
	if (levels === 0) return leaf;
	const inner = valueArbitrary(levels - 1);
	return fc.oneof(
		{ weight: 3, arbitrary: leaf },
		fc.array(inner, { maxLength: 5 }),
		fc.array(fc.tuple(keyArbitrary, inner), { maxLength: 5 }).map((pairs) => new Map<number | string, CborValue>(pairs)),
	);
}

function normalize(value: CborValue): CborValue {
	// -0 and 0 are different to deepEqual; fast-check can make -0.
	return value === 0 ? 0 : value;
}

test("property: decode(encode(value)) is the value, and the encoding is stable", async () => {
	await fc.assert(
		fc.property(valueArbitrary(MAX_DEPTH), (value) => {
			const encoded = encodeCbor(value);
			const decoded = decodeCbor(encoded, { maxBytes: encoded.length });
			const again = encodeCbor(decoded);
			assert.deepEqual(toHex(again), toHex(encoded));
			if (typeof value !== "number") assert.deepEqual(decoded, value);
			else assert.equal(decoded, normalize(value));
		}),
		{ numRuns: 1500 },
	);
});

test("property: cutting an encoding short is always refused as truncated", async () => {
	await fc.assert(
		fc.property(valueArbitrary(MAX_DEPTH), fc.nat(), (value, cut) => {
			const encoded = encodeCbor(value);
			const prefix = encoded.subarray(0, cut % encoded.length);
			assert.throws(
				() => decodeCbor(prefix, { maxBytes: encoded.length }),
				(error: unknown) => error instanceof CborError && error.code === "truncated",
			);
		}),
		{ numRuns: 800 },
	);
});

test("property: any byte appended to a complete encoding is refused as trailing", async () => {
	await fc.assert(
		fc.property(valueArbitrary(MAX_DEPTH), fc.nat({ max: 255 }), (value, extra) => {
			const encoded = encodeCbor(value);
			const longer = new Uint8Array(encoded.length + 1);
			longer.set(encoded);
			longer[encoded.length] = extra;
			assert.throws(
				() => decodeCbor(longer, { maxBytes: longer.length }),
				(error: unknown) => error instanceof CborError && error.code === "trailing_bytes" && error.offset === encoded.length,
			);
		}),
		{ numRuns: 500 },
	);
});

test("property: garbage either throws a CborError or is already in canonical form", async () => {
	await fc.assert(
		fc.property(fc.uint8Array({ maxLength: 64 }), (garbage) => {
			const bytes = new Uint8Array(garbage);
			let decoded: CborValue;
			try {
				decoded = decodeCbor(bytes, { maxBytes: 64 });
			} catch (error) {
				assert.ok(error instanceof CborError, `a non-CborError escaped: ${String(error)}`);
				return;
			}
			assert.equal(toHex(encodeCbor(decoded)), toHex(bytes), "an accepted input must be its own canonical encoding");
		}),
		{ numRuns: 5000 },
	);
});

test("property: one flipped bit in an encoding is refused or still canonical", async () => {
	await fc.assert(
		fc.property(valueArbitrary(MAX_DEPTH), fc.nat(), fc.nat({ max: 7 }), (value, position, bit) => {
			const bytes = encodeCbor(value);
			const index = position % bytes.length;
			bytes[index] = (bytes[index] ?? 0) ^ (1 << bit);
			try {
				const decoded = decodeCbor(bytes, { maxBytes: bytes.length });
				assert.equal(toHex(encodeCbor(decoded)), toHex(bytes));
			} catch (error) {
				assert.ok(error instanceof CborError, `a non-CborError escaped: ${String(error)}`);
			}
		}),
		{ numRuns: 3000 },
	);
});
