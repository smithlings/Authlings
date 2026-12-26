// I AM NOT DONE

// A replay store in memory has a size limit. When it is full, the easy move
// is to drop the oldest entry. That entry is a proof that can still pass the
// freshness check, and forgetting it makes that proof valid again.
//
// Attack: the attacker sends capacity-many fresh proofs of their own (any
// client can make them) and the store forgets the victim's captured proof,
// which is then replayed. Dropping a live entry reopens it; RFC 9449 section
// 11.1 asks servers to stop replay "for a limited time after their creation",
// so a full store of live entries must refuse.
//
//	if (this.#entries.size >= this.#capacity) throw new Error("full");
//
// TODO:
//  1. When the store is full of live entries, make setIfAbsent throw
//     instead of deleting one. Expired entries are already removed first.
export class BoundedReplayStore {
	readonly #entries = new Map<string, number>();
	readonly #capacity: number;
	readonly #now: () => number;

	constructor(capacity: number, now: () => number) {
		this.#capacity = capacity;
		this.#now = now;
	}

	get size(): number {
		return this.#entries.size;
	}

	/** True when stored now, false when the key is live already; throws when there is no room. */
	async setIfAbsent(key: string, ttlSeconds: number): Promise<boolean> {
		const now = this.#now();
		for (const [stored, expiresAt] of this.#entries) {
			if (expiresAt <= now) this.#entries.delete(stored);
		}
		if (this.#entries.has(key)) return false;
		if (this.#entries.size >= this.#capacity) {
			const [oldest] = this.#entries.keys();
			if (oldest !== undefined) this.#entries.delete(oldest);
		}
		this.#entries.set(key, now + ttlSeconds * 1000);
		return true;
	}
}
