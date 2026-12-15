// I AM NOT DONE

// Case mapping can send two different strings to the same one: the
// dotless i (U+0131) upper-cases to "I". GitHub, 2019: a reset lookup compared the
// upper-cased address typed by the user with the stored one, found a match
// for "m\u0131ke@example.org", and mailed the reset link to the address
// that was typed, which the attacker owned. GitHub's fix, in its write-up:
// "making sure the email address in the database matches the email address
// that initiated the reset flow".
//
//	outbox.push({ to: invoice.billingEmail, subject: "Receipt" }); // read from the record
//
// TODO:
//  1. Send the reset mail to the address stored on the account, whatever
//     text was typed.
export interface Mail {
	to: string;
	subject: string;
}

// The keys are upper-cased addresses, so the lookup ignores case.
export type Accounts = ReadonlyMap<string, string>;

export function requestReset(accounts: Accounts, outbox: Mail[], typed: string): void {
	const stored = accounts.get(typed.toUpperCase());
	if (stored === undefined) return;
	outbox.push({ to: typed, subject: "Reset your password" });
}
