import assert from "node:assert/strict";
import { test } from "node:test";
import { type Invoice, invoiceHandler } from "./invoices.ts";

export const shipped_failure = "an invoice that belongs to another user";

const invoices = new Map<string, Invoice>([
	["inv-alice-1", { id: "inv-alice-1", ownerId: "u-alice", totalCents: 4200 }],
	["inv-bob-1", { id: "inv-bob-1", ownerId: "u-bob", totalCents: 990_000 }],
]);
const sessions = new Map([
	["tok-alice", "u-alice"],
	["tok-bob", "u-bob"],
]);
const handler = invoiceHandler({ sessions, invoices });

function get(path: string, token?: string): Promise<Response> {
	const headers: Record<string, string> = token === undefined ? {} : { authorization: `Bearer ${token}` };
	return handler(new Request(`https://billing.example.com${path}`, { headers }));
}

test("a request without a session gets 401", async () => {
	const response = await get("/users/u-alice/invoices/inv-alice-1");
	assert.equal(response.status, 401, "no session, no invoice (RFC 9110 section 15.5.2)");
});

test("a user reads their own invoice", async () => {
	const response = await get("/users/u-alice/invoices/inv-alice-1", "tok-alice");
	assert.equal(response.status, 200, "alice owns inv-alice-1");
	const body = (await response.json()) as Invoice;
	assert.equal(body.totalCents, 4200);
});

test("a user cannot name another user in the path", async () => {
	const response = await get("/users/u-bob/invoices/inv-bob-1", "tok-alice");
	assert.equal(response.status, 404, "alice is not u-bob");
});

test("a user cannot read another user's invoice through their own path", async () => {
	const response = await get("/users/u-alice/invoices/inv-bob-1", "tok-alice");
	assert.equal(
		response.status,
		404,
		"an invoice that belongs to another user must answer 404 even under the caller's own path: check the loaded object's owner (OWASP API1:2023)",
	);
});

test("an unknown invoice answers 404", async () => {
	const response = await get("/users/u-alice/invoices/inv-none", "tok-alice");
	assert.equal(response.status, 404);
});
