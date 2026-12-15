// HOTP and TOTP as exercises 01 and 02 build them, kept here so this exercise is about the window.
import { createHmac, timingSafeEqual } from "node:crypto";

export const PERIOD_SECONDS = 30;

/** RFC 6238 section 4.2: the time step a clock reading (milliseconds) falls in. */
export function stepAt(nowMs: number): number {
	return Math.floor(nowMs / 1000 / PERIOD_SECONDS);
}

/** RFC 4226 section 5: a 6-digit HOTP for a counter. */
export function hotp(secret: Buffer, counter: number): string {
	const message = Buffer.alloc(8);
	message.writeBigUInt64BE(BigInt(counter));
	const mac = createHmac("sha1", secret).update(message).digest();
	const offset = mac.readUInt8(mac.length - 1) & 0x0f;
	return String((mac.readInt32BE(offset) & 0x7fffffff) % 10 ** 6).padStart(6, "0");
}

/** Compares two codes in constant time; a code of the wrong length never matches. */
export function codesEqual(a: string, b: string): boolean {
	const left = Buffer.from(a);
	const right = Buffer.from(b);
	return left.length === right.length && timingSafeEqual(left, right);
}
