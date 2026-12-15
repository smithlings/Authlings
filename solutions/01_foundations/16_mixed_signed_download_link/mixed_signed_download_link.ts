// A signed download link has to hold up the whole chapter. A signature proves
// the server made the link, not that it is still wanted, so the server
// enforces the expiry itself. Each field also has one spelling, and a
// parameter given twice is read differently by different parsers. A leaked or
// logged link stays a key when any of these is loose.
//
// RFC 7519 section 4.1.4: the expiration time is the time "on or after which
// the JWT MUST NOT be accepted for processing". RFC 4648 section 3.5:
// "multiple base-encoded strings can be decoded to the same binary data".
//
//	https://files.example.com/download?file=report.pdf&expires=1765000300&sig=...
//
// TODO:
//  1. Refuse the link when now() reaches expires (seconds since the epoch),
//     not only after it.
//  2. Refuse a link that repeats file, expires or sig.
//  3. Accept only the canonical spelling of expires (digits, no sign or
//     leading zero) and of sig (base64url, no padding, no spare bits).
import crypto from "node:crypto";

const mac = (key: Uint8Array, file: string, expires: number): Buffer =>
	crypto.createHmac("sha256", key).update(`${file}\n${expires}`).digest();

export function signLink(key: Uint8Array, file: string, expires: number): string {
	const sig = mac(key, file, expires).toString("base64url");
	return `https://files.example.com/download?${new URLSearchParams({ file, expires: String(expires), sig })}`;
}

// The file to serve, or undefined when the link is not valid.
export function verifyLink(key: Uint8Array, link: string, now: () => number): string | undefined {
	const params = new URL(link).searchParams;
	for (const name of ["file", "expires", "sig"]) if (params.getAll(name).length !== 1) return undefined;
	const file = params.get("file") as string;
	const rawExpires = params.get("expires") as string;
	const rawSig = params.get("sig") as string;
	if (!/^(0|[1-9][0-9]*)$/.test(rawExpires)) return undefined;
	const expires = Number(rawExpires);
	if (!Number.isSafeInteger(expires) || now() >= expires * 1000) return undefined;
	const sig = Buffer.from(rawSig, "base64url");
	if (sig.toString("base64url") !== rawSig) return undefined;
	return sig.length === 32 && crypto.timingSafeEqual(sig, mac(key, file, expires)) ? file : undefined;
}
