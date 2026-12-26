// I AM NOT DONE

// Most password rules in the wild (8 characters, one symbol, change every 90
// days) are ones NIST now forbids: length and a blocklist take their place.
// NIST SP 800-63B-4 section 3.1.1.2: verifiers "SHALL require
// passwords that are used as a single-factor authentication mechanism to be a
// minimum of 15 characters in length" (eight when only part of multi-factor),
// "SHALL NOT impose other composition rules", and "SHALL NOT require
// subscribers to change passwords periodically".
//
//	maxLength: 20,  // a value in the same shape, not the answer
//
// TODO:
//  1. Minimum 15 characters alone, 8 with a second factor.
//  2. Permit at least 64 characters.
//  3. Remove the composition rules and the rotation (null means never).
//  4. Turn the blocklist on, and force a change when compromise is evidenced.

export interface Policy {
	readonly minLengthAlone: number;
	readonly minLengthWithMfa: number;
	readonly maxLength: number;
	readonly requireUppercase: boolean;
	readonly requireDigit: boolean;
	readonly requireSymbol: boolean;
	/** Days between forced changes, or null for never. */
	readonly rotationDays: number | null;
	readonly checkBlocklist: boolean;
	readonly forceChangeOnCompromise: boolean;
}

// The classic corporate policy.
export const policy: Policy = {
	minLengthAlone: 8,
	minLengthWithMfa: 8,
	maxLength: 16,
	requireUppercase: true,
	requireDigit: true,
	requireSymbol: true,
	rotationDays: 90,
	checkBlocklist: false,
	forceChangeOnCompromise: false,
};
