// scrypt fills 128 * N * r bytes of memory per guess, which is what makes a
// GPU's thousand cores wait for RAM (RFC 7914 section 6, step 1: "p blocks of
// 128 * r octets", N of them). Node refuses to allocate more than `maxmem`,
// 32 MiB by default, so a call that asks for N=2^15, r=8 throws until you
// raise it. The OWASP minimum, "N=2^17 (128 MiB), r=8 (1024 bytes), p=1", is
// four times the default. N must be "a power of 2" larger than 1 (RFC 7914
// section 2).
//
//	scryptSync(password, salt, 32, { N: 1024, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }); // bytes
//
// TODO:
//  1. Pass a maxmem that covers 128 * r * (N + p + 2) bytes, the least Node
//     accepts for these parameters.
import { scryptSync } from "node:crypto";

export interface ScryptParams {
	readonly N: number;
	readonly r: number;
	readonly p: number;
}

/** Bytes of the big array V: N blocks of 128 * r bytes. */
export function memoryBytes(params: Pick<ScryptParams, "N" | "r">): number {
	return 128 * params.N * params.r;
}

export function scrypt(password: string, salt: Buffer, params: ScryptParams, length = 32): Buffer {
	return scryptSync(password, salt, length, { N: params.N, r: params.r, p: params.p, maxmem: 128 * params.r * (params.N + params.p + 2) });
}
