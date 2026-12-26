// A comparison that stops at the first differing byte takes longer the more
// leading bytes are right. An attacker who can time the answer tries all 256
// values of the first byte and keeps the slowest, then the second byte, and
// recovers a 32-byte MAC in at most 32 * 256 guesses instead of 2^256. Java's
// MessageDigest.isEqual compared this way and let attackers forge HMAC
// signatures (CVE-2009-3875). The verifier below charges the clock one
// millisecond per byte it compares, so the leak here is exact; over a network
// it is noisy, and attackers average many requests.
//
// RFC 7518 section 3.2: the HMAC comparison "MUST be done in a constant-time
// manner to thwart timing attacks."
//
//	const { accepted, spent } = timeGuess(verifier, clock, message, guess);
//
// TODO:
//  1. Recover the tag for the message one byte at a time, from how long each
//     guess takes, and return it.
import { createHmac } from "node:crypto";
import type { Clock } from "#kit/clock.ts";

export class TagVerifier {
	readonly #key: Uint8Array;
	readonly #clock: Clock;

	constructor(key: Uint8Array, clock: Clock) {
		this.#key = key;
		this.#clock = clock;
	}

	verify(message: string, tag: Uint8Array): boolean {
		const expected = createHmac("sha256", this.#key).update(message).digest();
		if (tag.length !== expected.length) return false;
		for (let i = 0; i < expected.length; i++) {
			this.#clock.advance(1);
			if (tag[i] !== expected[i]) return false;
		}
		return true;
	}
}

// What the attacker sees of one request: the answer, and how long it took.
export function timeGuess(verifier: TagVerifier, clock: Clock, message: string, tag: Uint8Array): { accepted: boolean; spent: number } {
	const before = clock.now();
	const accepted = verifier.verify(message, tag);
	return { accepted, spent: clock.now() - before };
}

export function forgeTag(verifier: TagVerifier, clock: Clock, message: string): Uint8Array {
	const tag = new Uint8Array(32);
	for (let i = 0; i < tag.length; i++) {
		let slowest = -1;
		let best = 0;
		for (let guess = 0; guess < 256; guess++) {
			tag[i] = guess;
			const { accepted, spent } = timeGuess(verifier, clock, message, tag);
			if (accepted) return tag;
			if (spent > slowest) {
				slowest = spent;
				best = guess;
			}
		}
		tag[i] = best;
	}
	return tag;
}
