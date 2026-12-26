import assert from "node:assert/strict";
import { test } from "node:test";
import { createInvoiceApi } from "./basic_only_over_https.ts";

export const shipped_failure = "a plain-HTTP request is redirected to https";

const checked: string[] = [];
const api = createInvoiceApi(async (userId, password) => {
	checked.push(userId);
	return userId === "ada" && password === "Lovelace-1843-notes";
});
const ada = `Basic ${Buffer.from("ada:Lovelace-1843-notes").toString("base64")}`;

test("a plain-HTTP request without credentials is redirected without a challenge", async () => {
	const response = await api(new Request("http://billing.example.com/invoices?year=2026"));
	assert.equal(
		response.status,
		308,
		"a plain-HTTP request is redirected to https, never challenged for a password (RFC 9110 section 17.16.1)",
	);
	assert.equal(response.headers.get("Location"), "https://billing.example.com/invoices?year=2026", "the redirect keeps the path and query");
	assert.equal(response.headers.get("WWW-Authenticate"), null, "a challenge on http: asks the browser to send the password in the clear");
});

test("credentials sent over plain HTTP are not used", async () => {
	checked.length = 0;
	const response = await api(new Request("http://billing.example.com/invoices", { headers: { Authorization: ada } }));
	assert.equal(response.status, 308, "a plain-HTTP request is redirected to https even when it carries credentials");
	assert.deepEqual(checked, [], "a password that crossed plain HTTP is not even checked (RFC 7617 section 4)");
});

test("an https request without credentials gets a Basic challenge", async () => {
	const response = await api(new Request("https://billing.example.com/invoices"));
	assert.equal(response.status, 401, "over https, missing credentials get 401 (RFC 9110 section 11.4)");
	assert.equal(
		response.headers.get("WWW-Authenticate"),
		'Basic realm="invoices", charset="UTF-8"',
		"the challenge names the realm (RFC 7617 section 2)",
	);
});

test("an https request with the right password gets the invoices", async () => {
	const response = await api(new Request("https://billing.example.com/invoices", { headers: { Authorization: ada } }));
	assert.equal(response.status, 200, "the right password over https is accepted");
	assert.deepEqual(await response.json(), { invoices: ["INV-2026-0042"], user: "ada" });
});

test("an https request with the wrong password gets 401", async () => {
	const wrong = `Basic ${Buffer.from("ada:guess").toString("base64")}`;
	const response = await api(new Request("https://billing.example.com/invoices", { headers: { Authorization: wrong } }));
	assert.equal(response.status, 401, "a wrong password gets 401 and a new challenge (RFC 9110 section 11.4)");
});
