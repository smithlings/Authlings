import assert from "node:assert/strict";
import { test } from "node:test";
import { crack, type LeakedRow, sha256Hex } from "./unsalted_table.ts";

export const shipped_failure = "one hash per guess";

const passwords: Record<string, string> = {
	"amara@example.com": "letmein2024",
	"bjorn@example.com": "correct horse battery staple",
	"chen@example.com": "letmein2024",
	"dalia@example.com": "a passphrase nobody put in a wordlist",
};
for (let i = 0; i < 200; i++) passwords[`member${i}@example.com`] = `unguessable passphrase number ${i}`;

const leak: LeakedRow[] = Object.entries(passwords).map(([username, password]) => ({ username, sha256Hex: sha256Hex(password) }));
const wordlist = ["123456", "password", "letmein2024", "qwerty", "correct horse battery staple", "iloveyou"];

test("every account whose password is in the wordlist is cracked", () => {
	const found = crack(leak, wordlist, sha256Hex);
	assert.equal(found.get("amara@example.com"), "letmein2024");
	assert.equal(found.get("chen@example.com"), "letmein2024", "two accounts with one password fall to one guess");
	assert.equal(found.get("bjorn@example.com"), "correct horse battery staple");
	assert.equal(found.size, 3, "only the three accounts whose passwords are in the wordlist are cracked");
});

test("without a salt, one hash per guess tests every account", () => {
	let calls = 0;
	const counted = (guess: string): string => {
		calls++;
		return sha256Hex(guess);
	};
	crack(leak, wordlist, counted);
	assert.ok(
		calls <= wordlist.length,
		`an unsalted table costs the attacker one hash per guess, not one per guess per account: ${wordlist.length} guesses took ${calls} hashes (OWASP Password Storage Cheat Sheet, Salting)`,
	);
});
