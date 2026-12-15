// I AM NOT DONE

// A blocklist refuses passwords attackers try first: breach corpuses, common
// words, and the name of the service or the username. It compares the whole
// password. A substring rule refuses "purple password sunrise lantern", a
// strong passphrase, and teaches users to avoid long ones. NIST SP 800-63B-4
// section 3.1.1.2: "The entire password SHALL be subject to comparison, not
// substrings or words that might be contained therein." Verifiers also
// "SHALL provide the reason for rejection".
//
//	new Set(["letmein"]).has("letmein2"); // false, though "letmein2" contains it
//
// TODO:
//  1. Match a word only when it equals the whole password (after NFC and
//     lower-casing, which the code already does).

export interface Context {
	readonly username: string;
	readonly service: string;
}

export type Verdict = { readonly ok: true } | { readonly ok: false; readonly reason: string };

export function checkBlocklist(password: string, context: Context, list: ReadonlySet<string>): Verdict {
	const candidate = password.normalize("NFC").toLowerCase();
	const matches = (word: string): boolean => candidate.includes(word.toLowerCase());
	if ([...list].some(matches)) return { ok: false, reason: "the password is on the blocklist of common and breached passwords" };
	if (matches(context.username)) return { ok: false, reason: "the password is the username" };
	if (matches(context.service)) return { ok: false, reason: "the password is the name of the service" };
	return { ok: true };
}
