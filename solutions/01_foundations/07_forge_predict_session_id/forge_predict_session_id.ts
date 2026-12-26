// Math.random and other general-purpose generators are built for speed and
// an even spread, not secrecy. Each output is a simple function of a small
// state, and a few outputs give the state away: form-data drew multipart
// boundaries from Math.random, and attackers who saw earlier outputs could
// predict them (CVE-2025-7783). The generator below is java.util.Random's
// 48-bit linear congruential generator. A session ID is two outputs, each the
// top 32 bits of the state, so only the low 16 bits of the state stay hidden.
//
// RFC 4086 section 6.1.3, on generators like this one: "none of the
// techniques discussed in this section is suitable for cryptographic use."
//
//	const high = BigInt(`0x${id.slice(0, 8)}`); // the first output
//	for (let low = 0n; low < 1n << 16n; low++) {} // 65,536 guesses
//
// TODO:
//  1. From one session ID, recover the generator's state, and return the
//     session ID it will issue next.
const MASK = (1n << 48n) - 1n;

// One step of the generator: state * 0x5DEECE66D + 0xB, mod 2^48.
export function step(state: bigint): bigint {
	return (state * 0x5deece66dn + 0xbn) & MASK;
}

// Two 32-bit outputs as 16 hex digits, the way the server prints them.
export function formatSessionId(first: bigint, second: bigint): string {
	return ((first << 32n) | second).toString(16).padStart(16, "0");
}

export class SessionIdGenerator {
	#state: bigint;

	constructor(seed: bigint) {
		this.#state = seed & MASK;
	}

	#output(): bigint {
		this.#state = step(this.#state);
		return this.#state >> 16n;
	}

	next(): string {
		const first = this.#output();
		return formatSessionId(first, this.#output());
	}
}

export function predictNext(observed: string): string {
	const first = BigInt(`0x${observed.slice(0, 8)}`);
	const second = BigInt(`0x${observed.slice(8)}`);
	for (let low = 0n; low < 1n << 16n; low++) {
		const state = step((first << 16n) | low);
		if (state >> 16n !== second) continue;
		const third = step(state);
		return formatSessionId(third >> 16n, step(third) >> 16n);
	}
	throw new Error(`${observed} did not come from this generator`);
}
