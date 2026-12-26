// I AM NOT DONE

// Password hashes differ in what they make expensive. MD5 and SHA-256 have no
// cost setting. PBKDF2 and bcrypt raise the time per guess, but a GPU or ASIC
// runs thousands side by side because each needs almost no memory (bcrypt's
// state is about 4 KiB). Memory-hard functions make every guess hold a large
// block of RAM. How they walk it matters: an index computed from the password
// (data-dependent) can leak through cache timing; a fixed walk
// (data-independent) resists that but is cheaper to attack by trading memory
// for time. RFC 9106 section 1: "Argon2id works as Argon2i for the first half
// of the first pass over the memory and as Argon2d for the rest". The OWASP
// Password Storage Cheat Sheet puts Argon2id first, says bcrypt "should only
// be used for password storage in legacy systems", and PBKDF2 "If FIPS-140
// compliance is required".
//
//	scrypt: { tunableCost: true, memory: "data-dependent" },  // RFC 7914 section 5
//
// TODO:
//  1. Correct the rows for bcrypt and Argon2d.
//  2. Pick the algorithm for a new store and for a FIPS-140 deployment.
export type Algorithm = "md5" | "sha256" | "pbkdf2-sha256" | "bcrypt" | "scrypt" | "argon2d" | "argon2i" | "argon2id";

export type MemoryAccess = "not memory-hard" | "data-dependent" | "data-independent" | "independent, then dependent";

export interface Traits {
	readonly tunableCost: boolean;
	readonly memory: MemoryAccess;
}

export const traits: Readonly<Record<Algorithm, Traits>> = {
	md5: { tunableCost: false, memory: "not memory-hard" },
	sha256: { tunableCost: false, memory: "not memory-hard" },
	"pbkdf2-sha256": { tunableCost: true, memory: "not memory-hard" },
	bcrypt: { tunableCost: true, memory: "data-dependent" },
	scrypt: { tunableCost: true, memory: "data-dependent" },
	argon2d: { tunableCost: true, memory: "independent, then dependent" },
	argon2i: { tunableCost: true, memory: "data-independent" },
	argon2id: { tunableCost: true, memory: "independent, then dependent" },
};

export const forNewStore: Algorithm = "bcrypt";

export const forFips: Algorithm = "sha256";
