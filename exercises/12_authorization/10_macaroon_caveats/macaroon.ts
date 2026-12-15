// I AM NOT DONE

// A macaroon is a bearer credential whose holder can narrow it but never
// widen it: each caveat is MACed with the previous signature as the key, so
// adding one is easy and removing one needs the root key. The verifier keeps
// the other half of the bargain: every caveat must hold, and a caveat it
// cannot evaluate does not hold. Skipping one hands the bearer authority a
// delegator took away. Birgisson et al., "Macaroons" (NDSS 2014) section
// II.A, Figure 3: "the service permits only requests that satisfy the
// macaroons' caveats".
//
//	const check = checkers.get(name);   // undefined for a caveat it does not know
//
// TODO:
//  1. Refuse the macaroon when a caveat names something the verifier has no
//     checker for.

import { createHmac, timingSafeEqual } from "node:crypto";

export interface Macaroon {
	readonly identifier: string;
	readonly caveats: readonly string[];
	readonly signature: Buffer;
}

export interface StorageRequest {
	readonly operation: "read" | "write";
	readonly chunk: number;
	readonly clientIp: string;
}

function mac(key: Buffer, message: string): Buffer {
	return createHmac("sha256", key).update(message).digest();
}

export function mint(rootKey: Buffer, identifier: string): Macaroon {
	return { identifier, caveats: [], signature: mac(rootKey, identifier) };
}

export function attenuate(macaroon: Macaroon, caveat: string): Macaroon {
	return {
		identifier: macaroon.identifier,
		caveats: [...macaroon.caveats, caveat],
		signature: mac(macaroon.signature, caveat),
	};
}

type Checker = (value: string, request: StorageRequest, now: number) => boolean;

const checkers = new Map<string, Checker>([
	["operation ==", (value, request) => request.operation === value],
	["chunk ==", (value, request) => String(request.chunk) === value],
	["time <", (value, _request, now) => now < Number(value)],
]);

function holds(caveat: string, request: StorageRequest, now: number): boolean {
	const [name, op, value] = caveat.split(" ");
	const check = checkers.get(`${name} ${op}`);
	if (check === undefined) {
		return true;
	}
	if (value === undefined) {
		return false;
	}
	return check(value, request, now);
}

export function verify(rootKey: Buffer, macaroon: Macaroon, request: StorageRequest, now: () => number): boolean {
	let signature = mac(rootKey, macaroon.identifier);
	for (const caveat of macaroon.caveats) {
		signature = mac(signature, caveat);
	}
	if (!timingSafeEqual(signature, macaroon.signature)) {
		return false;
	}
	return macaroon.caveats.every((caveat) => holds(caveat, request, now()));
}
