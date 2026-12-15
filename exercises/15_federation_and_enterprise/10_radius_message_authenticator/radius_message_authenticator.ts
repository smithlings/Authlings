// I AM NOT DONE

// A RADIUS response is checked with its Response Authenticator, an MD5 over
// the packet and the shared secret. Blast-RADIUS (CVE-2024-3596, Goldberg et
// al., "RADIUS/UDP Considered Harmful", USENIX Security 2024) uses an MD5
// chosen-prefix collision to turn an Access-Reject into an Access-Accept that
// still carries a valid Response Authenticator. The Message-Authenticator
// (RFC 2869 section 5.14) is an HMAC-MD5 under the secret and the collision
// does not reach it. draft-ietf-radext-deprecating-radius section 4.6: with
// the flag set, "Response packets which do not contain Message-Authenticator
// MUST be silently discarded". The attribute is type 80, 16 octets:
//
//	attributes(packet).find((attribute) => attribute.type === 80)
//
// TODO:
//  1. Discard an Access-Response without a Message-Authenticator, before any
//     other check.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const ACCESS_ACCEPT = 2;
export const ACCESS_REJECT = 3;
export const MESSAGE_AUTHENTICATOR = 80;

export interface Attribute {
	type: number;
	value: Buffer;
}

/** Attributes of a packet, from byte 20 (RFC 2865 section 3). Null when the lengths do not fit. */
export function attributes(packet: Buffer): Attribute[] | null {
	const out: Attribute[] = [];
	let offset = 20;
	while (offset < packet.length) {
		const length = packet[offset + 1];
		if (length === undefined || length < 2 || offset + length > packet.length) return null;
		out.push({ type: packet.readUInt8(offset), value: packet.subarray(offset + 2, offset + length) });
		offset += length;
	}
	return out;
}

function equal(a: Buffer, b: Buffer): boolean {
	return a.length === b.length && timingSafeEqual(a, b);
}

/** The packet with the request authenticator in place of its own, as both checks need (RFC 2865 section 3, RFC 2869 section 5.14). */
function withRequestAuthenticator(packet: Buffer, requestAuthenticator: Buffer): Buffer {
	return Buffer.concat([packet.subarray(0, 4), requestAuthenticator, packet.subarray(20)]);
}

/** The packet with the 16 octets of each Message-Authenticator zeroed, the form its HMAC covers (RFC 2869 section 5.14). */
function zeroMessageAuthenticator(packet: Buffer, attrs: readonly Attribute[]): Buffer {
	const zeroed = Buffer.from(packet);
	let offset = 20;
	for (const attribute of attrs) {
		if (attribute.type === MESSAGE_AUTHENTICATOR) zeroed.fill(0, offset + 2, offset + 18);
		offset += 2 + attribute.value.length;
	}
	return zeroed;
}

/** The code of a response the client accepts, or null when it discards the packet. */
export function acceptResponse(secret: Buffer, requestAuthenticator: Buffer, identifier: number, packet: Buffer): number | null {
	const attrs = attributes(packet);
	if (attrs === null || packet.length < 20 || packet.readUInt16BE(2) !== packet.length || packet[1] !== identifier) return null;
	const base = withRequestAuthenticator(packet, requestAuthenticator);
	const responseAuthenticator = createHash("md5").update(base).update(secret).digest();
	if (!equal(responseAuthenticator, packet.subarray(4, 20))) return null;
	const present = attrs.find((attribute) => attribute.type === MESSAGE_AUTHENTICATOR);
	if (present !== undefined && !equal(createHmac("md5", secret).update(zeroMessageAuthenticator(base, attrs)).digest(), present.value))
		return null;
	return packet.readUInt8(0);
}
