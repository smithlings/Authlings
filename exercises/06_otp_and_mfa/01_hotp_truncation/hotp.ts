// I AM NOT DONE

// An HOTP value is 4 bytes of the HMAC, picked by the last nibble, with the top
// bit cleared before the modulo. Without that, a byte of 0x80 or more makes the
// number negative in JavaScript and the code comes out as "-1234" or wrong.
// An implementation that skips the mask passes some counters and fails others.
// RFC 4226 section 5.3: "The reason for masking the most significant bit of P
// is to avoid confusion about signed vs. unsigned modulo computations."
//
//	mac.readInt32BE(offset)   // a signed 32-bit read: 0x80000000 and up read as negative
//
// TODO:
//  1. Return the last 31 bits of the 4 bytes in truncate, so the result is never negative.
import { createHmac } from "node:crypto";

/** RFC 4226 section 5.3: dynamic truncation of a 20-byte HMAC-SHA-1 value to 31 bits. */
export function truncate(mac: Buffer): number {
	const offset = mac.readUInt8(mac.length - 1) & 0x0f;
	return mac.readInt32BE(offset);
}

/** RFC 4226 section 5.4: HOTP(K, C) = Truncate(HMAC-SHA-1(K, C)) mod 10^digits. */
export function hotp(secret: Buffer, counter: number, digits = 6): string {
	const message = Buffer.alloc(8);
	message.writeBigUInt64BE(BigInt(counter));
	const mac = createHmac("sha1", secret).update(message).digest();
	return String(truncate(mac) % 10 ** digits).padStart(digits, "0");
}
