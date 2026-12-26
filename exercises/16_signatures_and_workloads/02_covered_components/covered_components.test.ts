import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { hs256Key } from "#kit/keys.ts";
import { type MessageInit, signRequest } from "../message_signatures/http_signature.ts";
import { verifyRequest } from "./covered_components.ts";

export const shipped_failure = "a signature that does not cover @method must be refused";

const policy = { keyid: "client-4821", required: ["@method", "@path", "@authority"] };
const clock = createClock(1_800_000_000_000);
const created = clock.now() / 1000;
const date = "Fri, 15 Jan 2027 08:00:00 GMT";

// What the attacker captured: a read signed by the API client, covering the date and the host only.
const captured: MessageInit = { method: "GET", headers: { date } };
const removal: MessageInit = { method: "DELETE", headers: { date } };

test("a signature that does not cover the method is refused", async () => {
	const key = await hs256Key();
	const sent = await signRequest("https://api.example.com/accounts/4821/reports", captured, key, {
		components: ["date", "@authority"],
		keyid: "client-4821",
		created,
	});
	assert.equal(
		await verifyRequest(sent, key, { ...policy, required: [] }),
		true,
		"setup: the captured signature is valid for what it covers",
	);
	// The attacker keeps both signature headers and changes what the signature does not cover.
	const replayed = new Request("https://api.example.com/accounts/4821", {
		method: "DELETE",
		headers: { date, "signature-input": sent.headers.get("signature-input") ?? "", signature: sent.headers.get("signature") ?? "" },
	});
	assert.equal(
		await verifyRequest(replayed, key, policy),
		false,
		"a signature that does not cover @method must be refused: the verifier should only trust what was signed (RFC 9421 section 7.2.1)",
	);
});

test("a signature that covers the method but not the path is refused", async () => {
	const key = await hs256Key();
	const sent = await signRequest("https://api.example.com/accounts/4821/reports", captured, key, {
		components: ["@method", "@authority"],
		keyid: "client-4821",
		created,
	});
	assert.equal(
		await verifyRequest(sent, key, policy),
		false,
		"every required component must be covered, @path included (RFC 9421 section 3.2.1)",
	);
});

test("a signature over an empty list of components is refused", async () => {
	const key = await hs256Key();
	const sent = await signRequest("https://api.example.com/accounts/4821", removal, key, { components: [], keyid: "client-4821", created });
	assert.equal(
		await verifyRequest(sent, key, policy),
		false,
		"an empty covered list could be applied to an unrelated message and must be refused (RFC 9421 B.2.1, section 7.2.1)",
	);
});

test("regression check: a request that covers every required component is accepted", async () => {
	const key = await hs256Key();
	const sent = await signRequest("https://api.example.com/accounts/4821", removal, key, {
		components: ["@method", "@path", "@authority", "date"],
		keyid: "client-4821",
		created,
	});
	assert.equal(await verifyRequest(sent, key, policy), true, "a fully covered request still verifies");
});

test("regression check: changing a covered component breaks the signature", async () => {
	const key = await hs256Key();
	const sent = await signRequest("https://api.example.com/accounts/4821", removal, key, {
		components: ["@method", "@path", "@authority"],
		keyid: "client-4821",
		created,
	});
	const moved = new Request("https://api.example.com/accounts/9999", {
		method: "DELETE",
		headers: { date, "signature-input": sent.headers.get("signature-input") ?? "", signature: sent.headers.get("signature") ?? "" },
	});
	assert.equal(await verifyRequest(moved, key, policy), false, "a changed path must fail the MAC");
});
