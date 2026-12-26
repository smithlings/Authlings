// I AM NOT DONE

// A password table hashed with SHA-256 and no salt can be attacked for every
// account at once: hash a guess, look the result up, move on. SHA-256 is
// built to be fast, which is right for files and wrong for passwords; one
// GPU runs billions a second. This is the offline dictionary attack every
// leaked unsalted table gets. OWASP Password Storage Cheat Sheet, Salting: a
// per-user salt forces cracking "one at a time using the respective salt
// rather than calculating a hash once and comparing it against every stored
// hash".
//
// Here you are the attacker. Index the leak by hash before guessing:
//
//	const byHash = new Map<string, string[]>();  // sha256 hex -> usernames
//
// TODO:
//  1. Make crack hash each word once and find every account that uses it,
//     instead of hashing every word again for every row.
import { createHash } from "node:crypto";

export interface LeakedRow {
	readonly username: string;
	readonly sha256Hex: string;
}

export function sha256Hex(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Returns username -> password for every row a word in the list matches. */
export function crack(rows: readonly LeakedRow[], wordlist: readonly string[], hash: (guess: string) => string): Map<string, string> {
	const found = new Map<string, string>();
	for (const row of rows) {
		for (const word of wordlist) {
			if (hash(word) === row.sha256Hex) {
				found.set(row.username, word);
			}
		}
	}
	return found;
}
