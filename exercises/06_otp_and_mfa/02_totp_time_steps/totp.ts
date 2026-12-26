// I AM NOT DONE

// TOTP is HOTP with the counter T = floor(unix time / 30). A counter that rounds
// instead of flooring moves to the next step half a period early, so the server
// and an authenticator app that follows the RFC disagree for 15 seconds of every 30.
// RFC 6238 section 4.2: "T = (Current Unix time - T0) / X, where the default
// floor function is used in the computation."
//
//	const unixSeconds = clock.now() / 1000;   // the clock counts milliseconds
//
// TODO:
//  1. Compute the time step in timeStep with the floor function.
import { createHmac } from "node:crypto";
import type { Mode } from "./vectors.ts";

const PERIOD_SECONDS = 30;

/** RFC 6238 section 4.2 with T0 = 0 and X = 30. */
export function timeStep(unixSeconds: number): number {
	return Math.round(unixSeconds / PERIOD_SECONDS);
}

/** RFC 6238 section 1.2: HOTP with the time step as counter and the hash chosen by the mode. */
export function totp(secret: Buffer, mode: Mode, unixSeconds: number, digits: number): string {
	const message = Buffer.alloc(8);
	message.writeBigUInt64BE(BigInt(timeStep(unixSeconds)));
	const mac = createHmac(mode.toLowerCase(), secret).update(message).digest();
	const offset = mac.readUInt8(mac.length - 1) & 0x0f;
	const truncated = mac.readInt32BE(offset) & 0x7fffffff;
	return String(truncated % 10 ** digits).padStart(digits, "0");
}
