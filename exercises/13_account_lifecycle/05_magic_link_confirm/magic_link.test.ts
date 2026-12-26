import assert from "node:assert/strict";
import { test } from "node:test";
import { createMagicLinks } from "./magic_link.ts";

export const shipped_failure = "a GET must not use up the magic link";

const origin = "https://app.example.com";

function confirm(token: string): Request {
	return new Request(`${origin}/magic`, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({ token }),
	});
}

test("a scanner that opens the link does not spend it", async () => {
	const links = createMagicLinks();
	const token = links.issue("amara@example.com");
	const scan = await links.handler(new Request(`${origin}/magic?token=${token}`));
	assert.equal(scan.headers.get("set-cookie"), null, "a GET must not use up the magic link or sign anyone in (RFC 9110 section 9.2.1)");
	const click = await links.handler(confirm(token));
	assert.equal(click.status, 200, "a GET must not use up the magic link: the user's confirmation after a scan must still sign in");
	assert.ok(click.headers.get("set-cookie")?.startsWith("session="), "the confirmation sets the session");
});

test("the confirmation works once", async () => {
	const links = createMagicLinks();
	const token = links.issue("amara@example.com");
	assert.equal((await links.handler(confirm(token))).status, 200);
	assert.equal((await links.handler(confirm(token))).status, 401, "a spent link must be refused");
});

test("an unknown token is refused", async () => {
	const links = createMagicLinks();
	assert.equal((await links.handler(confirm("not-a-token"))).status, 401);
});
