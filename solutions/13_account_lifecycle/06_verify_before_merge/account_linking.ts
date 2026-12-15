// An attacker registers the victim's address with a password of their own
// before the victim ever signs up. When the victim later signs in with an
// identity provider that confirms the address, a service that links by email
// hands over an account the attacker can still enter: the Classic-Federated
// Merge pre-hijacking attack (Sudhodanan and Paverd, USENIX Security 2022).
// Their section 6.2.1: services should require "the verification to be
// successfully completed before allowing any further actions associated with
// the account".
//
//	if (!record.verified) record.sessions.clear(); // drop what the unverified owner holds
//
// TODO:
//  1. When an IdP sign-in claims an account that was never verified, remove
//     the password that was set before verification.
export interface Account {
	email: string;
	password: string | undefined;
	verified: boolean;
}

export interface Service {
	accounts: Map<string, Account>;
	signUp(email: string, password: string): void;
	confirmEmail(email: string): void;
	login(email: string, password: string): boolean;
	signInWithIdp(email: string, emailVerified: boolean): Account | undefined;
}

export function createService(): Service {
	const accounts = new Map<string, Account>();
	return {
		accounts,
		signUp(email, password) {
			if (accounts.has(email)) return;
			accounts.set(email, { email, password, verified: false });
		},
		confirmEmail(email) {
			const account = accounts.get(email);
			if (account !== undefined) account.verified = true;
		},
		login(email, password) {
			const account = accounts.get(email);
			return account !== undefined && account.password !== undefined && account.password === password;
		},
		signInWithIdp(email, emailVerified) {
			if (!emailVerified) return undefined;
			const existing = accounts.get(email);
			if (existing !== undefined) {
				if (!existing.verified) existing.password = undefined;
				existing.verified = true;
				return existing;
			}
			const created: Account = { email, password: undefined, verified: true };
			accounts.set(email, created);
			return created;
		},
	};
}
