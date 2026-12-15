// I AM NOT DONE

// Argon2 comes in three variants. Argon2d reads memory in an order that
// depends on the password, which leaks through cache timing; Argon2i reads in
// a fixed order, which resists that but gives an attacker time-memory trade-
// offs (RFC 9106 section 7). Argon2id does Argon2i first and Argon2d after.
// RFC 9106 section 1: "Argon2id MUST be supported by any implementation of
// this document, whereas Argon2d and Argon2i MAY be supported." Node has
// it as crypto.argon2Sync and names the parameters differently from the RFC:
// m is `memory` in KiB, t is `passes`, p is `parallelism`, the salt is `nonce`.
//
//	argon2Sync(variant, { message, nonce, memory: 19_456, passes: 2, parallelism: 1, tagLength: 32 })
//
// TODO:
//  1. Use Argon2id, so the RFC 9106 section 5.3 test vector comes out.
import { argon2Sync } from "node:crypto";

export interface Argon2Cost {
	/** m, in KiB */
	readonly memoryKiB: number;
	/** t, the number of passes */
	readonly passes: number;
	/** p, the number of lanes */
	readonly parallelism: number;
}

export interface Argon2Options {
	readonly tagLength?: number;
	/** K, the secret value (RFC 9106 section 3.1); a pepper goes here. */
	readonly secret?: Buffer;
	/** X, the associated data. */
	readonly associatedData?: Buffer;
}

export function argon2Hash(password: Buffer, salt: Buffer, cost: Argon2Cost, options: Argon2Options = {}): Buffer {
	return argon2Sync("argon2d", {
		message: password,
		nonce: salt,
		memory: cost.memoryKiB,
		passes: cost.passes,
		parallelism: cost.parallelism,
		tagLength: options.tagLength ?? 32,
		...(options.secret ? { secret: options.secret } : {}),
		...(options.associatedData ? { associatedData: options.associatedData } : {}),
	});
}
