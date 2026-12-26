// A user is the pair of the issuer and the sub claim. An email claim is a
// property the provider reports, and some providers let the user choose it.
// Attack: nOAuth (Descope, 2023). In a multi-tenant Azure AD app the email claim
// was mutable and unverified, so an attacker set it to the victim's address and
// "Log in with Microsoft" opened the victim's account.
// OpenID Connect Core 1.0 section 5.7: "the only guaranteed unique identifier
// for a given End-User is the combination of the iss Claim and the sub Claim."
// Claims "such as email, phone_number, preferred_username, and name MUST NOT be
// used as unique identifiers for the End-User".
//
//	accounts.find((account) => account.issuer === issuer && account.sub === sub)
//
// TODO:
//  1. Find the account by issuer and sub, and create one when there is none.
//  2. Keep the email as a property of the account and never look an account up
//     by it.

export interface Account {
	id: string;
	issuer: string;
	sub: string;
	email: string;
}

export interface IdTokenClaims {
	iss: string;
	sub: string;
	email: string;
}

/** Returns the account for a verified ID token, creating it in accounts on first sign-in. */
export function accountFor(accounts: Account[], claims: IdTokenClaims): Account {
	const known = accounts.find((account) => account.issuer === claims.iss && account.sub === claims.sub);
	if (known !== undefined) return known;
	const created = { id: `acct-${accounts.length + 1}`, issuer: claims.iss, sub: claims.sub, email: claims.email };
	accounts.push(created);
	return created;
}
