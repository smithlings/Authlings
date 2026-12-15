import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { signLink, verifyLink } from "./mixed_signed_download_link.ts";

export const shipped_failure = "refused once its expires time";

const key = crypto.randomBytes(32);
const start = 1_765_000_000_000;
const expires = start / 1000 + 300;

function setup(): { link: string; now: () => number; clock: ReturnType<typeof createClock> } {
	const clock = createClock(start);
	return { link: signLink(key, "report.pdf", expires), now: clock.now, clock };
}

// Replace one parameter of a link, or add one.
function withParam(link: string, name: string, value: string, mode: "set" | "add" = "set"): string {
	const url = new URL(link);
	if (mode === "set") url.searchParams.set(name, value);
	else url.searchParams.append(name, value);
	return url.toString();
}

test("a link is refused once its expires time has come", () => {
	const { link, now, clock } = setup();
	assert.equal(verifyLink(key, link, now), "report.pdf", "a fresh link serves its file");
	clock.set(expires * 1000 - 1);
	assert.equal(verifyLink(key, link, now), "report.pdf", "a link works until the last millisecond before expires");
	clock.set(expires * 1000);
	assert.equal(
		verifyLink(key, link, now),
		undefined,
		"a link is refused once its expires time has come: a signature proves origin, not freshness",
	);
	clock.advance(86_400_000);
	assert.equal(verifyLink(key, link, now), undefined, "a day later it is still refused");
});

test("a link that changes its file or its expires is refused", () => {
	const { link, now } = setup();
	assert.equal(verifyLink(key, withParam(link, "file", "payroll.xlsx"), now), undefined, "the file is covered by the MAC");
	assert.equal(verifyLink(key, withParam(link, "expires", String(expires + 3600)), now), undefined, "the expiry is covered by the MAC");
});

test("a repeated parameter is refused", () => {
	const { link, now } = setup();
	for (const name of ["file", "expires", "sig"]) {
		const value = new URL(link).searchParams.get(name) as string;
		assert.equal(
			verifyLink(key, withParam(link, name, name === "file" ? "payroll.xlsx" : value, "add"), now),
			undefined,
			`a link with two ${name} parameters is ambiguous and must be refused: another reader may take the other one (RFC 8259 section 4 names the same problem)`,
		);
	}
});

test("a second spelling of expires is refused", () => {
	const { link, now } = setup();
	for (const spelling of [
		`0${expires}`,
		`+${expires}`,
		`${expires}.0`,
		` ${expires}`,
		`${expires / 1000}e3`,
		`0x${expires.toString(16)}`,
	]) {
		assert.equal(
			verifyLink(key, withParam(link, "expires", spelling), now),
			undefined,
			`expires=${JSON.stringify(spelling)} is a second spelling of one number`,
		);
	}
});

test("a second spelling of the signature is refused", () => {
	const { link, now } = setup();
	const sig = new URL(link).searchParams.get("sig") as string;
	assert.equal(sig.length, 43, "a 32-byte MAC is 43 base64url characters");
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	const last = alphabet.indexOf(sig.slice(-1));
	const spare = `${sig.slice(0, -1)}${alphabet[last ^ 1]}`;
	assert.equal(
		Buffer.from(spare, "base64url").equals(Buffer.from(sig, "base64url")),
		true,
		"the test's alternative spelling decodes to the same bytes",
	);
	assert.equal(
		verifyLink(key, withParam(link, "sig", spare), now),
		undefined,
		"nonzero trailing bits are a second spelling (RFC 4648 section 3.5)",
	);
	assert.equal(
		verifyLink(key, withParam(link, "sig", `${sig}=`), now),
		undefined,
		"padding is not part of base64url here (RFC 7515 section 2)",
	);
	assert.equal(verifyLink(key, withParam(link, "sig", `${sig}\n`), now), undefined, "stray characters are not skipped");
	assert.equal(verifyLink(key, withParam(link, "sig", sig.slice(0, 22)), now), undefined, "a truncated MAC is refused, not thrown at");
	assert.equal(verifyLink(key, withParam(link, "sig", ""), now), undefined, "a missing MAC is refused");
});

test("the MAC is compared with crypto.timingSafeEqual", (t) => {
	const { link, now } = setup();
	const spy = t.mock.method(crypto, "timingSafeEqual");
	verifyLink(key, link, now);
	assert.ok(spy.mock.callCount() >= 1, "the MAC must be compared with crypto.timingSafeEqual (RFC 7518 section 3.2)");
	assert.doesNotThrow(() => verifyLink(key, withParam(link, "sig", "AAAA"), now), "a wrong-length MAC must not make timingSafeEqual throw");
});
