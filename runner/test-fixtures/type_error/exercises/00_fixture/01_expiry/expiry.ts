// I AM NOT DONE

// RFC 7519 section 4.1.4: the token "MUST NOT be accepted for processing" on
// or after the exp time.
//
// TODO:
//  1. Refuse the token at the instant exp names, not one second later.
export function isExpired(exp: number, now: number): boolean {
	const limit: number = String(exp);
	return now > limit;
}
