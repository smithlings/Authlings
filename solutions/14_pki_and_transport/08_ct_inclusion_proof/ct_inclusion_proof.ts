// Certificate Transparency logs every certificate a CA issues in a Merkle
// tree, so a mis-issued certificate for your domain cannot stay hidden. A
// log that hands out a promise (an SCT) and never adds the certificate is
// caught by asking for an inclusion proof (RFC 9162 section 11.3). The
// proof is a list of sibling hashes; the entry's index says on which side
// each one goes, so a fold that ignores the index proves nothing. RFC 9162
// section 2.1.3.2 gives the algorithm: "Set fn to leaf_index and sn to
// tree_size - 1", then for each p: if LSB(fn) is set or fn equals sn,
// r = HASH(0x01 || p || r), and while LSB(fn) is not set and fn is not 0,
// shift fn and sn right; otherwise r = HASH(0x01 || r || p). Then shift
// fn and sn right once. Fail if sn is 0 before the path ends; succeed only
// if sn is 0 and r equals the root. Fail first if leaf_index >= tree_size.
//
//	r.equals(root)  // Buffer comparison
//
// TODO:
//  1. Replace the fold in verifyInclusion with the steps of section 2.1.3.2.
import { createHash } from "node:crypto";

function sha256(...parts: Uint8Array[]): Buffer {
	const hash = createHash("sha256");
	for (const part of parts) hash.update(part);
	return hash.digest();
}

// RFC 9162 section 2.1.1: leaves and nodes hash with different prefixes, so
// an interior node can never be passed off as a leaf.
export function leafHash(entry: Uint8Array): Buffer {
	return sha256(Uint8Array.of(0x00), entry);
}

function nodeHash(left: Uint8Array, right: Uint8Array): Buffer {
	return sha256(Uint8Array.of(0x01), left, right);
}

export function verifyInclusion(
	entry: Uint8Array,
	leafIndex: number,
	treeSize: number,
	proof: readonly Uint8Array[],
	root: Uint8Array,
): boolean {
	if (leafIndex >= treeSize) return false;
	let fn = leafIndex;
	let sn = treeSize - 1;
	let r = leafHash(entry);
	for (const p of proof) {
		if (sn === 0) return false;
		if ((fn & 1) === 1 || fn === sn) {
			r = nodeHash(p, r);
			while ((fn & 1) === 0 && fn !== 0) {
				fn >>= 1;
				sn >>= 1;
			}
		} else {
			r = nodeHash(r, p);
		}
		fn >>= 1;
		sn >>= 1;
	}
	return sn === 0 && r.equals(root);
}
