// SHA-256 written out so that it can be resumed: a digest is the hash's whole
// internal state, so anyone holding a digest can keep hashing from where it
// stopped. node:crypto cannot do this, which is why the exercise ships its own.
// FIPS 180-4 section 6.2.2 is the algorithm; the test checks this file
// against node:crypto.

const K = Uint32Array.from([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
	0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
	0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
	0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
	0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const INITIAL = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);

const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));

function compress(state: Uint32Array, block: DataView, offset: number): void {
	const w = new Uint32Array(64);
	for (let i = 0; i < 16; i++) w[i] = block.getUint32(offset + i * 4);
	for (let i = 16; i < 64; i++) {
		const a = w[i - 15] as number;
		const b = w[i - 2] as number;
		const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
		const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
		w[i] = ((w[i - 16] as number) + s0 + (w[i - 7] as number) + s1) >>> 0;
	}
	let [a, b, c, d, e, f, g, h] = state as unknown as [number, number, number, number, number, number, number, number];
	for (let i = 0; i < 64; i++) {
		const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + (K[i] as number) + (w[i] as number)) >>> 0;
		const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
		h = g;
		g = f;
		f = e;
		e = (d + t1) >>> 0;
		d = c;
		c = b;
		b = a;
		a = (t1 + t2) >>> 0;
	}
	const sum = [a, b, c, d, e, f, g, h];
	for (let i = 0; i < 8; i++) state[i] = ((state[i] as number) + (sum[i] as number)) >>> 0;
}

// The bytes SHA-256 appends to a message of `length` bytes: a 1 bit, zeros up
// to 56 mod 64, then the length in bits as 64 bits (FIPS 180-4 section 5.1.1).
export function padding(length: number): Uint8Array {
	const zeros = (119 - (length % 64)) % 64;
	const out = new Uint8Array(1 + zeros + 8);
	out[0] = 0x80;
	new DataView(out.buffer).setBigUint64(1 + zeros, BigInt(length) * 8n);
	return out;
}

function toBytes(state: Uint32Array): Uint8Array {
	const out = new Uint8Array(32);
	const view = new DataView(out.buffer);
	for (let i = 0; i < 8; i++) view.setUint32(i * 4, state[i] as number);
	return out;
}

function run(state: Uint32Array, data: Uint8Array): Uint8Array {
	const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
	for (let offset = 0; offset < data.length; offset += 64) compress(state, view, offset);
	return toBytes(state);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.length;
	}
	return out;
}

export function sha256(data: Uint8Array): Uint8Array {
	return run(Uint32Array.from(INITIAL), concat(data, padding(data.length)));
}

// Continue a hash from its digest, as if `processed` bytes had already gone in
// (a multiple of 64, padding included) and `data` came next.
export function sha256Resume(digest: Uint8Array, processed: number, data: Uint8Array): Uint8Array {
	if (digest.length !== 32 || processed % 64 !== 0) throw new RangeError("resume needs a 32-byte digest and a whole number of blocks");
	const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
	const state = Uint32Array.from({ length: 8 }, (_, i) => view.getUint32(i * 4));
	return run(state, concat(data, padding(processed + data.length)));
}
