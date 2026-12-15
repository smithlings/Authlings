import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createLoginService, MAX_FAILURES } from "./login.ts";
import { hotp, stepAt } from "./otp.ts";

export const shipped_failure = "the same code is accepted only once";

const password = "a long passphrase of plain words";
const home = "198.51.100.20";

function setup() {
	const clock = createClock(1_800_000_030_000);
	const service = createLoginService(clock.now);
	const enrollment = service.register("amara@example.com", password);
	service.register("chen@example.org", "another passphrase of plain words");
	const code = (): string => hotp(enrollment.totpSecret, stepAt(clock.now()));
	const wrong = (right: string): string => (right === "000000" ? "000001" : "000000");
	const signIn = (options: { user?: string; password?: string; otp?: string; recovery?: string; address?: string }): Promise<Response> => {
		const basic = Buffer.from(`${options.user ?? "amara@example.com"}:${options.password ?? password}`).toString("base64");
		const headers: Record<string, string> = { authorization: `Basic ${basic}` };
		if (options.otp !== undefined) headers["x-otp"] = options.otp;
		if (options.recovery !== undefined) headers["x-recovery-code"] = options.recovery;
		return service.handle(new Request("https://example.com/login", { method: "POST", headers }), options.address ?? home);
	};
	return { clock, service, enrollment, code, wrong, signIn };
}

test("a password and a current code sign in; a missing code gets the 401 challenge", async () => {
	const { code, signIn } = setup();
	const challenge = await signIn({});
	assert.equal(challenge.status, 401);
	assert.match(challenge.headers.get("www-authenticate") ?? "", /^Basic realm=/, "a 401 carries a challenge (RFC 9110 section 15.5.2)");
	assert.equal((await signIn({ otp: code() })).status, 200);
});

test("an unknown user and a wrong password get the same answer", async () => {
	const { code, signIn } = setup();
	const wrongPassword = await signIn({ password: "not the passphrase at all", otp: code() });
	const unknown = await signIn({ user: "nobody@example.com", otp: code() });
	assert.equal(wrongPassword.status, 401);
	assert.equal(unknown.status, 401);
	assert.equal(await unknown.text(), await wrongPassword.text(), "the body must not tell which part was wrong");
});

test("the same code is accepted only once", async () => {
	const { code, signIn } = setup();
	const otp = code();
	assert.equal((await signIn({ otp })).status, 200);
	assert.equal(
		(await signIn({ otp })).status,
		401,
		"the same code is accepted only once: a replay inside the step must fail (RFC 6238 section 5.2)",
	);
});

test("guesses from many addresses count against one account", async () => {
	const { code, wrong, signIn } = setup();
	const guess = wrong(code());
	for (let i = 0; i < MAX_FAILURES; i++) {
		assert.equal((await signIn({ otp: guess, address: `203.0.113.${i + 1}` })).status, 401);
	}
	const response = await signIn({ otp: code(), address: "203.0.113.200" });
	assert.equal(
		response.status,
		429,
		"failures are counted per account, so a new address does not start a new count (RFC 4226 section 7.3, NIST SP 800-63B-4 section 3.2.2)",
	);
});

test("another account is not locked by the first one's failures", async () => {
	const { code, wrong, signIn, service } = setup();
	for (let i = 0; i < MAX_FAILURES; i++) await signIn({ otp: wrong(code()) });
	assert.equal((await signIn({ otp: code() })).status, 429);
	assert.equal((await signIn({ user: "chen@example.org", password: "another passphrase of plain words", otp: "000000" })).status, 401);
	assert.equal(service.audit.at(-1)?.outcome, "refused", "the audit trail names the address and the outcome");
});

test("a recovery code works once", async () => {
	const { enrollment, signIn } = setup();
	const [first, second] = enrollment.recoveryCodes;
	assert.ok(first && second);
	assert.equal((await signIn({ recovery: first })).status, 200);
	assert.equal((await signIn({ recovery: first })).status, 401, "a recovery code works only once (NIST SP 800-63B-4 section 3.1.2.2)");
	assert.equal((await signIn({ recovery: second })).status, 200, "the other codes keep working");
});
