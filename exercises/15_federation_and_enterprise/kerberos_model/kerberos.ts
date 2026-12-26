// A toy Kerberos for this chapter's exercises. It keeps the structure of
// RFC 4120 and drops the encoding: every encrypted part is AES-256-GCM
// from node:crypto over a JSON value, and the key usage number of RFC 4120
// section 7.5.1 is bound in as additional authenticated data, so a part
// sealed for one purpose does not open for another.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export const TICKET = 2; // AS-REP and TGS-REP ticket, sealed in the service key
export const TGS_AUTHENTICATOR = 7; // sealed in the TGS session key
export const AP_AUTHENTICATOR = 11; // sealed in the application session key

export const REALM = "EXAMPLE.COM";
export const MAX_LIFETIME_MS = 10 * 60 * 60 * 1000;
export const CLOCK_SKEW_MS = 5 * 60 * 1000;

export function newKey(): Buffer {
	return randomBytes(32);
}

export function seal(key: Buffer, usage: number, value: unknown): string {
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	cipher.setAAD(Buffer.from(String(usage)));
	const body = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
	return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64");
}

/** The decrypted value, or null when the key or the usage is wrong or the bytes were changed. */
export function open<T>(key: Buffer, usage: number, sealed: string): T | null {
	try {
		const raw = Buffer.from(sealed, "base64");
		const decipher = createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
		decipher.setAAD(Buffer.from(String(usage)));
		decipher.setAuthTag(raw.subarray(12, 28));
		const plain = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
		return JSON.parse(plain.toString("utf8")) as T;
	} catch {
		return null;
	}
}

/** The encrypted part of a ticket (RFC 4120 section 5.3, EncTicketPart). */
export interface TicketPart {
	client: string;
	groups: string[];
	sessionKey: string; // base64
	endTime: number;
}

/** The encrypted part of an authenticator (RFC 4120 section 5.5.1). */
export interface AuthenticatorPart {
	client: string;
	ctime: number;
}

export function makeAuthenticator(sessionKey: Buffer, usage: number, client: string, now: number): string {
	const part: AuthenticatorPart = { client, ctime: now };
	return seal(sessionKey, usage, part);
}

/** The keys a KDC holds: krbtgt newest first (the password history is 2), and one key per service. */
export interface Kdc {
	krbtgt: Buffer[];
	services: Map<string, Buffer>;
}

export function createKdc(services: readonly string[]): Kdc {
	return { krbtgt: [newKey()], services: new Map(services.map((name) => [name, newKey()])) };
}

/** A krbtgt password change: a new key in front, the previous one still accepted, older ones gone. */
export function rotateKrbtgt(kdc: Kdc): void {
	kdc.krbtgt = [newKey(), ...kdc.krbtgt].slice(0, 2);
}

/** The krbtgt key the KDC seals new TGTs with. */
export function currentKrbtgt(kdc: Kdc): Buffer {
	const [key] = kdc.krbtgt;
	if (key === undefined) throw new RangeError("the KDC has no krbtgt key");
	return key;
}

/** The long-term key of a service the KDC knows. */
export function serviceKey(kdc: Kdc, service: string): Buffer {
	const key = kdc.services.get(service);
	if (key === undefined) throw new RangeError(`unknown service ${service}`);
	return key;
}

export interface Granted {
	ticket: string;
	sessionKey: Buffer;
}

/** The AS exchange, reduced to its result: a TGT sealed in the krbtgt key, and its session key. */
export function issueTgt(kdc: Kdc, client: string, groups: string[], now: number): Granted {
	const sessionKey = newKey();
	const part: TicketPart = { client, groups, sessionKey: sessionKey.toString("base64"), endTime: now + MAX_LIFETIME_MS };
	return { ticket: seal(currentKrbtgt(kdc), TICKET, part), sessionKey };
}

/**
 * The TGS exchange. The TGT must open under a krbtgt key the KDC accepts, and
 * the authenticator under the session key found inside it (RFC 4120 section
 * 3.3.2). The service ticket carries the client and groups from the TGT.
 */
export function grantServiceTicket(kdc: Kdc, tgt: string, authenticator: string, service: string, now: number): Granted | null {
	const serviceKey = kdc.services.get(service);
	if (serviceKey === undefined) return null;
	for (const krbtgt of kdc.krbtgt) {
		const part = open<TicketPart>(krbtgt, TICKET, tgt);
		if (part === null || now >= part.endTime) continue;
		const proof = open<AuthenticatorPart>(Buffer.from(part.sessionKey, "base64"), TGS_AUTHENTICATOR, authenticator);
		if (proof === null || proof.client !== part.client || Math.abs(now - proof.ctime) > CLOCK_SKEW_MS) return null;
		const sessionKey = newKey();
		const issued: TicketPart = {
			client: part.client,
			groups: part.groups,
			sessionKey: sessionKey.toString("base64"),
			endTime: part.endTime,
		};
		return { ticket: seal(serviceKey, TICKET, issued), sessionKey };
	}
	return null;
}
