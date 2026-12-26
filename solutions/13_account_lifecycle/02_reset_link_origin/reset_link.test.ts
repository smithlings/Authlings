import assert from "node:assert/strict";
import { test } from "node:test";
import { createForgotHandler, type Mail } from "./reset_link.ts";

export const shipped_failure = "the reset link must use the configured origin";

const configured = "https://app.example.com";
const victim = "amara@example.com";

function forgot(url: string, email: string, headers: Record<string, string> = {}): Request {
	return new Request(url, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
		body: new URLSearchParams({ email }),
	});
}

test("a reset link made for a request to another host still points at the configured origin", async () => {
	const outbox: Mail[] = [];
	const handler = createForgotHandler({ origin: configured, outbox, accounts: new Set([victim]) });
	const response = await handler(forgot("https://attacker.invalid/forgot", victim, { "x-forwarded-host": "attacker.invalid" }));
	assert.equal(response.status, 202);
	assert.equal(outbox.length, 1, "the victim gets one mail");
	assert.equal(
		new URL(outbox[0]?.link ?? "https://missing.invalid").origin,
		configured,
		"the reset link must use the configured origin and ignore the Host the client sent (OWASP Forgot Password Cheat Sheet)",
	);
});

test("the link carries a token for the reset page", async () => {
	const outbox: Mail[] = [];
	const handler = createForgotHandler({ origin: configured, outbox, accounts: new Set([victim]) });
	await handler(forgot(`${configured}/forgot`, victim));
	const link = new URL(outbox[0]?.link ?? "https://missing.invalid");
	assert.equal(link.pathname, "/reset");
	assert.ok((link.searchParams.get("token") ?? "").length >= 43, "a 256-bit token is 43 base64url characters");
});

test("an address without an account gets no mail and the same answer", async () => {
	const outbox: Mail[] = [];
	const handler = createForgotHandler({ origin: configured, outbox, accounts: new Set([victim]) });
	const response = await handler(forgot(`${configured}/forgot`, "stranger@example.org"));
	assert.equal(response.status, 202);
	assert.equal(outbox.length, 0);
});
