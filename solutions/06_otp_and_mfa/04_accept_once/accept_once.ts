// A code is valid for its whole time step, so someone who reads it over a
// shoulder, or a phishing proxy that relays it, can type it again before the
// step ends. The verifier has to remember the last step each account used.
// RFC 6238 section 5.2: "The verifier MUST NOT accept the second attempt of the
// OTP after the successful validation has been issued for the first OTP". NIST
// SP 800-63B-4 section 3.1.4.2: "Verifiers SHALL accept a given OTP only once while it is valid".
//
//	const last = lastStep.get(account) ?? -1;   // -1 until the account has used a code
//
// TODO:
//  1. Refuse a code whose step is not later than the last step accepted for the account.
import { codesEqual, hotp, stepAt } from "./otp.ts";

export interface OtpVerifier {
	verify(account: string, code: string): boolean;
}

export function createOtpVerifier(secrets: ReadonlyMap<string, Buffer>, now: () => number): OtpVerifier {
	const lastStep = new Map<string, number>();
	return {
		verify(account, code) {
			const secret = secrets.get(account);
			if (!secret) return false;
			const step = stepAt(now());
			for (const offset of [-1, 0, 1]) {
				if (!codesEqual(code, hotp(secret, step + offset))) continue;
				if (step + offset <= (lastStep.get(account) ?? -1)) return false;
				lastStep.set(account, step + offset);
				return true;
			}
			return false;
		},
	};
}
