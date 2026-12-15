// A sign-in with a password and a second factor, from three chapters at once.
// Password: scrypt with a salt, compared in constant time (01, 02), and the same answer for an
// unknown user. TOTP: window of one step (03). Three rules are missing: a TOTP code works once
// (04, RFC 6238 section 5.2), failures are counted per account whatever address they come from
// (05, RFC 4226 section 7.3), and a recovery code is spent when used (06, NIST SP 800-63B-4 section 3.1.2.2).
//
//	failures.set(key, (failures.get(key) ?? 0) + 1);   // the counter's key decides who is limited
//
// TODO:
//  1. Refuse a TOTP code whose step is not later than the account's last accepted step.
//  2. Key the failure counter by the account, so a new address does not start a new count.
//  3. Delete a recovery code from the account's store when it is redeemed.
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { codesEqual, hotp, stepAt } from "./otp.ts";

/** Our own limit. NIST SP 800-63B-4 section 3.2.2 allows at most 100 consecutive failures. */
export const MAX_FAILURES = 10;

// Chapter 02 picks real costs; this one keeps the tests fast.
const SCRYPT = { N: 2 ** 14, r: 8, p: 1 };

interface Account {
	salt: Buffer;
	hash: Buffer;
	totpSecret: Buffer;
	lastStep: number;
	recovery: Set<string>;
}

export interface Enrollment {
	totpSecret: Buffer;
	recoveryCodes: string[];
}

export interface AuditEntry {
	address: string;
	username: string;
	outcome: "signed-in" | "refused" | "locked";
}

export interface LoginService {
	register(username: string, password: string): Enrollment;
	handle(request: Request, address: string): Promise<Response>;
	readonly audit: readonly AuditEntry[];
}

const sha256Hex = (value: string): string => createHash("sha256").update(value).digest("hex");

function parseBasic(header: string | null): { username: string; password: string } | undefined {
	const encoded = /^Basic ([A-Za-z0-9+/]+=*)$/.exec(header ?? "")?.[1];
	if (!encoded) return undefined;
	const text = Buffer.from(encoded, "base64").toString("utf8");
	const colon = text.indexOf(":");
	return colon < 0 ? undefined : { username: text.slice(0, colon), password: text.slice(colon + 1) };
}

export function createLoginService(now: () => number): LoginService {
	const accounts = new Map<string, Account>();
	const failures = new Map<string, number>();
	const audit: AuditEntry[] = [];
	// An unknown username is checked against this record so it costs one hash too (chapter 02).
	const decoy = { salt: randomBytes(16), hash: randomBytes(32) };

	const unauthorized = (): Response =>
		new Response("Sign-in failed", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="example.com", charset="UTF-8"' } });

	function acceptTotp(account: Account, code: string): boolean {
		const step = stepAt(now());
		for (const offset of [-1, 0, 1]) {
			if (!codesEqual(code, hotp(account.totpSecret, step + offset))) continue;
			if (step + offset <= account.lastStep) return false;
			account.lastStep = step + offset;
			return true;
		}
		return false;
	}

	function redeem(account: Account, code: string): boolean {
		return account.recovery.delete(sha256Hex(code));
	}

	return {
		audit,
		register(username, password) {
			const salt = randomBytes(16);
			const totpSecret = randomBytes(20);
			const recoveryCodes = Array.from({ length: 10 }, () => randomBytes(16).toString("base64url"));
			accounts.set(username, {
				salt,
				hash: scryptSync(password.normalize("NFC"), salt, 32, SCRYPT),
				totpSecret,
				lastStep: -1,
				recovery: new Set(recoveryCodes.map(sha256Hex)),
			});
			return { totpSecret, recoveryCodes };
		},
		async handle(request, address) {
			const credentials = parseBasic(request.headers.get("authorization"));
			if (!credentials) return unauthorized();
			const { username, password } = credentials;
			const key = username;
			const record = (outcome: AuditEntry["outcome"]): void => {
				audit.push({ address, username, outcome });
			};
			if ((failures.get(key) ?? 0) >= MAX_FAILURES) {
				record("locked");
				return new Response("Too many failed attempts", { status: 429 });
			}
			const fail = (): Response => {
				failures.set(key, (failures.get(key) ?? 0) + 1);
				record("refused");
				return unauthorized();
			};
			const account = accounts.get(username);
			const known = account ?? decoy;
			const candidate = scryptSync(password.normalize("NFC"), known.salt, 32, SCRYPT);
			const passwordMatches = timingSafeEqual(candidate, known.hash);
			if (!account || !passwordMatches) return fail();
			const otp = request.headers.get("x-otp");
			const recovery = request.headers.get("x-recovery-code");
			if (otp === null && recovery === null) return unauthorized();
			const second = otp !== null ? acceptTotp(account, otp) : redeem(account, recovery ?? "");
			if (!second) return fail();
			failures.delete(key);
			record("signed-in");
			return new Response("Signed in", { status: 200 });
		},
	};
}
