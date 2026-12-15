import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { hs256Key } from "#kit/keys.ts";
import type { Json } from "../jws/jws.ts";
import { contentDigest, signRequest } from "../message_signatures/http_signature.ts";
import { createReceiver } from "./signed_webhook.ts";

export const shipped_failure = "a body that does not match content-digest must be refused";

const start = 1_800_000_000_000;
const url = "https://shop.example.com/webhooks/payments";
const keyid = "payments-provider";
const body = '{"type":"payment.succeeded","order":"A-1001","amount":1999}';

async function setup(): Promise<{
	key: CryptoKey;
	handle: (request: Request) => Promise<Response>;
	events: Json[];
	clock: ReturnType<typeof createClock>;
}> {
	const key = await hs256Key();
	const clock = createClock(start);
	const events: Json[] = [];
	const handle = createReceiver({ key, keyid, seen: new Set(), now: clock.now, onEvent: (event) => events.push(event) });
	return { key, handle, events, clock };
}

function webhook(key: CryptoKey, nonce: string, components: readonly string[] = ["@method", "@path", "content-digest"]): Promise<Request> {
	return signRequest(
		url,
		{ method: "POST", headers: { "content-type": "application/json", "content-digest": contentDigest(body) }, body },
		key,
		{ components, keyid, created: start / 1000, nonce },
	);
}

test("a body that does not match content-digest is refused", async () => {
	const { key, handle, events } = await setup();
	const signed = await webhook(key, "nonce-1");
	// The attacker keeps the headers, which are signed, and swaps the body, which is not.
	const swapped = new Request(url, {
		method: "POST",
		headers: signed.headers,
		body: body.replace("1999", "1"),
	});
	assert.equal(
		(await handle(swapped)).status,
		401,
		"a body that does not match content-digest must be refused: the signature covers the digest header, and the receiver has to recompute it from the body (RFC 9530 section 6.1)",
	);
	assert.deepEqual(events, [], "the swapped body never reaches the application");
});

test("a request is refused the second time its nonce is seen", async () => {
	const { key, handle, events } = await setup();
	const signed = await webhook(key, "nonce-1");
	assert.equal((await handle(signed.clone())).status, 202, "the first delivery is accepted");
	assert.equal(
		(await handle(signed.clone())).status,
		401,
		"the same signed request must be refused when sent again (RFC 9421 section 7.2.2)",
	);
	assert.equal(events.length, 1, "the event is processed once");
});

test("the MAC is compared with crypto.timingSafeEqual", async (t) => {
	const { key, handle } = await setup();
	const spy = t.mock.method(crypto, "timingSafeEqual");
	const signed = await webhook(key, "nonce-1");
	const mac = Buffer.from((signed.headers.get("signature") ?? "").slice("sig1=:".length, -1), "base64");
	mac[0] = (mac[0] ?? 0) ^ 1;
	const wrong = new Request(url, {
		method: "POST",
		headers: { ...Object.fromEntries(signed.headers), signature: `sig1=:${mac.toString("base64")}:` },
		body,
	});
	assert.equal((await handle(wrong)).status, 401, "a MAC that differs in one bit is refused");
	assert.ok(spy.mock.callCount() >= 1, "the MAC must be compared with crypto.timingSafeEqual (RFC 7518 section 3.2)");
});

test("regression check: a signed webhook is accepted and its event delivered", async () => {
	const { key, handle, events } = await setup();
	assert.equal((await handle(await webhook(key, "nonce-1"))).status, 202, "the provider's request is accepted");
	assert.deepEqual(events, [JSON.parse(body)], "the event reaches the application");
});

test("regression check: a signature that does not cover content-digest is refused", async () => {
	const { key, handle, events } = await setup();
	assert.equal(
		(await handle(await webhook(key, "nonce-1", ["@method", "@path"]))).status,
		401,
		"the digest must be under the signature (RFC 9530 section 6.3)",
	);
	assert.deepEqual(events, [], "nothing is delivered");
});

test("regression check: a signature older than five minutes is refused", async () => {
	const { key, handle, clock } = await setup();
	const signed = await webhook(key, "nonce-1");
	clock.advance(301_000);
	assert.equal((await handle(signed)).status, 401, "created bounds the age of the signature (RFC 9421 section 3.2.1)");
});

test("regression check: a request without a Content-Digest header is refused", async () => {
	const { key, handle } = await setup();
	const bare = await signRequest(url, { method: "POST", headers: { "content-type": "application/json" }, body }, key, {
		components: ["@method", "@path"],
		keyid,
		created: start / 1000,
		nonce: "nonce-1",
	});
	assert.equal((await handle(bare)).status, 401, "a body with no digest to check cannot be trusted");
});
