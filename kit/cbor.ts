// A strict CBOR decoder and encoder (RFC 8949) for the WebAuthn chapter.
// WebAuthn Level 3 section 2.4 says decoders "SHOULD reject CBOR that is not
// validly encoded in the CTAP2 canonical CBOR encoding form and SHOULD
// reject messages with duplicate map keys". This one does: it accepts only
// the CTAP2 canonical form (CTAP 2.2 section 8), which is also the only form
// the encoder writes. CBOR is not the lesson, so the exercises import it.
//
// Accepted: unsigned and negative integers in the safe integer range, byte
// and text strings, arrays, maps with integer or text keys, false, true,
// null and undefined. Refused: indefinite lengths, tags, floats, other
// simple values, non-shortest heads, unsorted or duplicate map keys, more
// than four levels of nesting, invalid UTF-8 and trailing bytes.

/** A byte array over a plain ArrayBuffer, the type WebCrypto accepts. */
export type Bytes = Uint8Array<ArrayBuffer>;

export type CborKey = number | string;
export type CborValue = number | string | Uint8Array | boolean | null | undefined | readonly CborValue[] | CborMap;
export type CborMap = ReadonlyMap<CborKey, CborValue>;

export type CborErrorCode =
	| "bad_option"
	| "too_large"
	| "truncated"
	| "trailing_bytes"
	| "malformed"
	| "indefinite_length"
	| "non_canonical"
	| "unsorted_keys"
	| "duplicate_key"
	| "unsupported_key"
	| "too_deep"
	| "tag"
	| "float"
	| "simple_value"
	| "integer_range"
	| "bad_utf8"
	| "unsupported_value";

export class CborError extends Error {
	readonly code: CborErrorCode;
	/** The byte offset of the item that was refused, or -1 when the encoder refused a value. */
	readonly offset: number;

	constructor(code: CborErrorCode, message: string, offset: number) {
		super(`cbor: ${message}`);
		this.name = "CborError";
		this.code = code;
		this.offset = offset;
	}
}

export interface CborLimits {
	/**
	 * The largest input accepted, in bytes. Required: the caller knows how big
	 * an attestation object or a COSE key it expects. CTAP 2.2 section 8 makes
	 * authenticators accept at least 1024 bytes; an attestation object with a
	 * certificate chain is larger, so pick a bound for the message you parse.
	 */
	readonly maxBytes: number;
}

/**
 * CTAP 2.2 section 8: "the depth of nested CBOR structures used by all
 * message encodings is limited to at most four (4) levels of any combination
 * of CBOR maps and/or CBOR arrays". Fixed, because the spec fixes it.
 */
export const MAX_DEPTH = 4;

const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const textEncoder = new TextEncoder();

const MAJOR_UNSIGNED = 0;
const MAJOR_NEGATIVE = 1;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const MAJOR_MAP = 5;
const MAJOR_TAG = 6;
const MAJOR_SIMPLE = 7;

const SIMPLE_FALSE = 20;
const SIMPLE_TRUE = 21;
const SIMPLE_NULL = 22;
const SIMPLE_UNDEFINED = 23;

/** Decodes one CBOR item that must fill the whole input. */
export function decodeCbor(bytes: Uint8Array, limits: CborLimits): CborValue {
	const { value, length } = decodeCborPrefix(bytes, limits);
	if (length !== bytes.length) {
		throw new CborError("trailing_bytes", `${bytes.length - length} bytes follow the first item`, length);
	}
	return value;
}

/**
 * Decodes the one CBOR item at the start of bytes and says how many bytes it
 * used. Authenticator data needs this: the COSE key in attested credential
 * data is followed by more bytes, and only the CBOR item says where it ends
 * (WebAuthn Level 3 section 6.1).
 */
export function decodeCborPrefix(bytes: Uint8Array, limits: CborLimits): { value: CborValue; length: number } {
	checkLimits(limits);
	if (bytes.length > limits.maxBytes) {
		throw new CborError("too_large", `input is ${bytes.length} bytes, more than maxBytes ${limits.maxBytes}`, 0);
	}
	const reader = new Reader(bytes);
	const value = reader.item(0);
	return { value, length: reader.offset };
}

function checkLimits(limits: CborLimits): void {
	if (!Number.isSafeInteger(limits.maxBytes) || limits.maxBytes < 1) {
		throw new CborError("bad_option", `maxBytes must be a positive whole number, got ${limits.maxBytes}`, -1);
	}
}

interface Head {
	major: number;
	info: number;
	/** The argument: an integer value, a length, a count or a simple value. */
	argument: bigint;
	start: number;
}

class Reader {
	readonly bytes: Uint8Array;
	offset = 0;

	constructor(bytes: Uint8Array) {
		this.bytes = bytes;
	}

	item(depth: number): CborValue {
		const head = this.head();
		switch (head.major) {
			case MAJOR_UNSIGNED:
				return this.integer(head.argument, head.start);
			case MAJOR_NEGATIVE:
				return this.integer(-1n - head.argument, head.start);
			case MAJOR_BYTES:
				return this.take(head).slice();
			case MAJOR_TEXT:
				return this.text(head);
			case MAJOR_ARRAY:
				return this.array(head, depth + 1);
			case MAJOR_MAP:
				return this.map(head, depth + 1);
			case MAJOR_TAG:
				throw new CborError("tag", "tags are not allowed in CTAP2 canonical CBOR (CTAP 2.2 section 8)", head.start);
			default:
				return this.simple(head);
		}
	}

	head(): Head {
		const start = this.offset;
		const initial = this.bytes[start];
		if (initial === undefined) throw new CborError("truncated", "input ends where an item should start", start);
		this.offset += 1;
		const major = initial >> 5;
		const info = initial & 0x1f;
		if (info < 24) return { major, info, argument: BigInt(info), start };
		if (info === 31) {
			if (major === MAJOR_SIMPLE) throw new CborError("malformed", "a break code with no indefinite-length item open", start);
			if (major >= MAJOR_BYTES && major <= MAJOR_MAP) {
				throw new CborError("indefinite_length", "indefinite-length items are not allowed (CTAP 2.2 section 8)", start);
			}
			throw new CborError("malformed", `additional information 31 is not valid for major type ${major} (RFC 8949 section 3)`, start);
		}
		if (info > 27) throw new CborError("malformed", `additional information ${info} is reserved (RFC 8949 section 3)`, start);
		const size = 1 << (info - 24);
		if (this.offset + size > this.bytes.length) throw new CborError("truncated", "input ends inside an item head", start);
		let argument = 0n;
		for (let i = 0; i < size; i++) argument = (argument << 8n) | BigInt(this.bytes[this.offset + i] ?? 0);
		this.offset += size;
		if (major === MAJOR_SIMPLE) {
			if (info !== 24) throw new CborError("float", "floating-point values are not supported in WebAuthn CBOR", start);
			// RFC 8949 section 3.3: a one-byte simple value below 32 is not well-formed.
			if (argument < 32n) throw new CborError("malformed", `simple value ${argument} must use the one-byte head`, start);
			return { major, info, argument, start };
		}
		// CTAP 2.2 section 8: integers and lengths "MUST be encoded as small as possible".
		const smallest = info === 24 ? 24n : 1n << BigInt(8 * (size / 2));
		if (argument < smallest) {
			throw new CborError("non_canonical", `${argument} is not in the shortest form (CTAP 2.2 section 8)`, start);
		}
		return { major, info, argument, start };
	}

	integer(value: bigint, start: number): number {
		if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(Number.MIN_SAFE_INTEGER)) {
			throw new CborError("integer_range", `${value} is outside the safe integer range`, start);
		}
		return Number(value);
	}

	length(head: Head): number {
		// A declared length longer than what is left is refused before any
		// allocation, so a five-byte input cannot ask for four gigabytes.
		if (head.argument > BigInt(this.bytes.length - this.offset)) {
			throw new CborError("truncated", `a length of ${head.argument} runs past the end of the input`, head.start);
		}
		return Number(head.argument);
	}

	take(head: Head): Uint8Array {
		const length = this.length(head);
		const out = this.bytes.subarray(this.offset, this.offset + length);
		this.offset += length;
		return out;
	}

	text(head: Head): string {
		const raw = this.take(head);
		try {
			return textDecoder.decode(raw);
		} catch {
			throw new CborError("bad_utf8", "a text string is not valid UTF-8 (RFC 8949 section 3.1)", head.start);
		}
	}

	array(head: Head, depth: number): CborValue[] {
		this.checkDepth(depth, head.start);
		// Every item takes at least one byte, so the count is bounded by the input.
		const count = this.length(head);
		const out: CborValue[] = [];
		for (let i = 0; i < count; i++) out.push(this.item(depth));
		return out;
	}

	map(head: Head, depth: number): CborMap {
		this.checkDepth(depth, head.start);
		const count = this.length(head);
		const out = new Map<CborKey, CborValue>();
		let previous: Uint8Array | undefined;
		for (let i = 0; i < count; i++) {
			const keyStart = this.offset;
			const key = this.item(depth);
			if (typeof key !== "number" && typeof key !== "string") {
				throw new CborError("unsupported_key", "map keys must be integers or text strings", keyStart);
			}
			const encodedKey = this.bytes.subarray(keyStart, this.offset);
			if (previous !== undefined) {
				const order = compareKeys(previous, encodedKey);
				if (order === 0) throw new CborError("duplicate_key", `map key ${JSON.stringify(key)} appears twice`, keyStart);
				if (order > 0) {
					throw new CborError("unsorted_keys", `map key ${JSON.stringify(key)} is out of canonical order (CTAP 2.2 section 8)`, keyStart);
				}
			}
			previous = encodedKey;
			out.set(key, this.item(depth));
		}
		return out;
	}

	simple(head: Head): CborValue {
		switch (Number(head.argument)) {
			case SIMPLE_FALSE:
				return false;
			case SIMPLE_TRUE:
				return true;
			case SIMPLE_NULL:
				return null;
			case SIMPLE_UNDEFINED:
				return undefined;
			default:
				throw new CborError("simple_value", `simple value ${head.argument} is not supported`, head.start);
		}
	}

	checkDepth(depth: number, start: number): void {
		if (depth > MAX_DEPTH) {
			throw new CborError("too_deep", `more than ${MAX_DEPTH} levels of maps and arrays (CTAP 2.2 section 8)`, start);
		}
	}
}

/**
 * The CTAP2 key order: lower major type first, then the shorter encoding,
 * then byte-wise lexical order. Both arguments are encoded keys.
 */
function compareKeys(a: Uint8Array, b: Uint8Array): number {
	const majorA = (a[0] ?? 0) >> 5;
	const majorB = (b[0] ?? 0) >> 5;
	if (majorA !== majorB) return majorA - majorB;
	if (a.length !== b.length) return a.length - b.length;
	for (let i = 0; i < a.length; i++) {
		const difference = (a[i] ?? 0) - (b[i] ?? 0);
		if (difference !== 0) return difference;
	}
	return 0;
}

/** Encodes a value in the CTAP2 canonical form: shortest heads, sorted map keys. */
export function encodeCbor(value: CborValue): Bytes {
	const parts: Bytes[] = [];
	encodeInto(value, parts, 0);
	const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

function encodeInto(value: CborValue, parts: Bytes[], depth: number): void {
	if (value === false) parts.push(Uint8Array.of(0xe0 | SIMPLE_FALSE));
	else if (value === true) parts.push(Uint8Array.of(0xe0 | SIMPLE_TRUE));
	else if (value === null) parts.push(Uint8Array.of(0xe0 | SIMPLE_NULL));
	else if (value === undefined) parts.push(Uint8Array.of(0xe0 | SIMPLE_UNDEFINED));
	else if (typeof value === "number") {
		if (!Number.isSafeInteger(value)) {
			throw new CborError("unsupported_value", `only safe integers can be encoded, got ${value}`, -1);
		}
		parts.push(value >= 0 ? encodeHead(MAJOR_UNSIGNED, value) : encodeHead(MAJOR_NEGATIVE, -1 - value));
	} else if (typeof value === "string") {
		const bytes = textEncoder.encode(value);
		if (textDecoder.decode(bytes) !== value) {
			throw new CborError("unsupported_value", "a string with a lone surrogate has no UTF-8 encoding", -1);
		}
		parts.push(encodeHead(MAJOR_TEXT, bytes.length), bytes);
	} else if (value instanceof Uint8Array) {
		parts.push(encodeHead(MAJOR_BYTES, value.length), value.slice());
	} else if (Array.isArray(value)) {
		checkEncodeDepth(depth + 1);
		parts.push(encodeHead(MAJOR_ARRAY, value.length));
		for (const item of value) encodeInto(item, parts, depth + 1);
	} else if (value instanceof Map) {
		checkEncodeDepth(depth + 1);
		const entries: { key: Bytes; value: CborValue }[] = [];
		for (const [key, item] of value as CborMap) {
			if (typeof key !== "number" && typeof key !== "string") {
				throw new CborError("unsupported_key", "map keys must be integers or text strings", -1);
			}
			entries.push({ key: encodeCbor(key), value: item });
		}
		entries.sort((a, b) => compareKeys(a.key, b.key));
		parts.push(encodeHead(MAJOR_MAP, entries.length));
		for (const entry of entries) {
			parts.push(entry.key);
			encodeInto(entry.value, parts, depth + 1);
		}
	} else {
		throw new CborError("unsupported_value", `cannot encode ${Object.prototype.toString.call(value)}`, -1);
	}
}

function checkEncodeDepth(depth: number): void {
	if (depth > MAX_DEPTH) throw new CborError("too_deep", `more than ${MAX_DEPTH} levels of maps and arrays (CTAP 2.2 section 8)`, -1);
}

function encodeHead(major: number, argument: number): Bytes {
	const type = major << 5;
	if (argument < 24) return Uint8Array.of(type | argument);
	if (argument < 0x100) return Uint8Array.of(type | 24, argument);
	if (argument < 0x10000) return Uint8Array.of(type | 25, argument >> 8, argument & 0xff);
	if (argument < 0x100000000) {
		const out = new Uint8Array(5);
		out[0] = type | 26;
		new DataView(out.buffer).setUint32(1, argument);
		return out;
	}
	const out = new Uint8Array(9);
	out[0] = type | 27;
	new DataView(out.buffer).setBigUint64(1, BigInt(argument));
	return out;
}
