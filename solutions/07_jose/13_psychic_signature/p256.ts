// ECDSA over P-256 with BigInt, so the verification steps of FIPS 186-5
// section 6.4.2 are visible. Not for production: it is slow and not constant
// time. It assumes the caller has done step 1 (r and s in [1, n - 1]).

const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const generator: Point = {
	x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
	y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};

/** A point on the curve. null is the point at infinity. */
export type Point = { x: bigint; y: bigint } | null;

function mod(value: bigint, modulus: bigint): bigint {
	const result = value % modulus;
	return result >= 0n ? result : result + modulus;
}

function power(base: bigint, exponent: bigint, modulus: bigint): bigint {
	let result = 1n;
	let square = mod(base, modulus);
	for (let e = exponent; e > 0n; e >>= 1n) {
		if (e & 1n) result = mod(result * square, modulus);
		square = mod(square * square, modulus);
	}
	return result;
}

/** The inverse by Fermat's little theorem. The inverse of 0 comes out as 0. */
function invert(value: bigint, modulus: bigint): bigint {
	return power(value, modulus - 2n, modulus);
}

function add(a: Point, b: Point): Point {
	if (a === null) return b;
	if (b === null) return a;
	if (a.x === b.x && mod(a.y + b.y, p) === 0n) return null;
	const slope = a.x === b.x ? mod((3n * a.x * a.x - 3n) * invert(2n * a.y, p), p) : mod((b.y - a.y) * invert(b.x - a.x, p), p);
	const x = mod(slope * slope - a.x - b.x, p);
	return { x, y: mod(slope * (a.x - x) - a.y, p) };
}

function multiply(scalar: bigint, point: Point): Point {
	let result: Point = null;
	let addend = point;
	for (let k = scalar; k > 0n; k >>= 1n) {
		if (k & 1n) result = add(result, addend);
		addend = add(addend, addend);
	}
	return result;
}

export function bigIntFromBytes(bytes: Uint8Array): bigint {
	return bytes.reduce((acc, byte) => (acc << 8n) | BigInt(byte), 0n);
}

/**
 * Steps 2 to 8 of FIPS 186-5 section 6.4.2 for a 256-bit digest. A point at
 * infinity has no x-coordinate here, so it reads as 0.
 */
export function verifyDigest(publicKey: { x: bigint; y: bigint }, digest: Uint8Array, r: bigint, s: bigint): boolean {
	const w = invert(s, n);
	const u = mod(bigIntFromBytes(digest) * w, n);
	const v = mod(r * w, n);
	const point = add(multiply(u, generator), multiply(v, publicKey));
	return mod(point === null ? 0n : point.x, n) === r;
}
