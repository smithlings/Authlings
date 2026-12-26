// I AM NOT DONE

// A security question such as "mother's maiden name" is answered with facts
// that appear in public records and social media, so whoever can look them up
// can take the account. OWASP Forgot Password Cheat Sheet: their answers are
// "frequently being easily guessable or obtainable by attackers". OWASP ASVS
// 5.0 requirement 6.4.2: "password hints or knowledge-based authentication
// (so-called "secret questions") are not present". NIST SP 800-63B-4 section
// 4.2.1 lists four classes of recovery: saved recovery codes, issued recovery
// codes, recovery contacts and repeated identity proofing.
//
//	if (proof.kind !== "issued_code") return false; // only the listed classes
//
// TODO:
//  1. Refuse a security answer as proof. Only the recovery code issued to
//     the account's address may recover it.
export interface Account {
	password: string;
	issuedCode: string;
	maidenName: string;
}

export interface Proof {
	kind: "issued_code" | "security_answer";
	value: string;
}

export function recover(account: Account, proof: Proof, newPassword: string): boolean {
	const ok = proof.kind === "issued_code" ? proof.value === account.issuedCode : proof.value === account.maidenName;
	if (!ok) return false;
	account.password = newPassword;
	return true;
}
