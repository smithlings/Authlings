// I AM NOT DONE

// A phone's clock and the server's differ by a few seconds, so a verifier also
// tries the neighbouring time steps. Each step it tries is another 10^6-to-1
// guess handed to an attacker for free: Microsoft's sign-in accepted a code for
// about 3 minutes, six times the 30 s a code lives (Oasis Security, "AuthQuake", 2024).
// RFC 6238 section 5.2: "We RECOMMEND that at most one time step is allowed as
// the network delay."
//
//	for (let offset = -WINDOW; offset <= WINDOW; offset++) { /* try step + offset */ }
//
// TODO:
//  1. Make WINDOW the number of steps to accept on each side of the current one,
//     as the RFC recommends.
import { codesEqual, hotp, stepAt } from "./otp.ts";

export const WINDOW = 10;

export function verifyTotp(secret: Buffer, code: string, now: () => number): boolean {
	const step = stepAt(now());
	let accepted = false;
	for (let offset = -WINDOW; offset <= WINDOW; offset++) {
		if (codesEqual(code, hotp(secret, step + offset))) accepted = true;
	}
	return accepted;
}
