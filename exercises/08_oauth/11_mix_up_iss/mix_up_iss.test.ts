import assert from "node:assert/strict";
import { test } from "node:test";
import { type AuthorizationServer, readAuthorizationResponse } from "./mix_up_iss.ts";

export const shipped_failure = "mix-up: a response from";

const legitimate: AuthorizationServer = {
	issuer: "https://id.example.com",
	tokenEndpoint: "https://id.example.com/token",
	issParameterSupported: true,
};
const attacker: AuthorizationServer = {
	issuer: "https://id.attacker.invalid",
	tokenEndpoint: "https://id.attacker.invalid/token",
	issParameterSupported: true,
};
const servers = [legitimate, attacker];

test("a response from the server the user was sent to is accepted", () => {
	const flow = { issuer: legitimate.issuer, state: "a1b2c3" };
	const result = readAuthorizationResponse(
		servers,
		flow,
		new URLSearchParams({ code: "c-legitimate", state: "a1b2c3", iss: legitimate.issuer }),
	);
	assert.ok(result.ok);
	assert.equal(result.server.tokenEndpoint, legitimate.tokenEndpoint);
});

test("a server that sends iss must send it every time", () => {
	const flow = { issuer: legitimate.issuer, state: "a1b2c3" };
	const result = readAuthorizationResponse(servers, flow, new URLSearchParams({ code: "c-legitimate", state: "a1b2c3" }));
	assert.equal(result.ok, false, "a response without iss from a server that supports it must be refused (RFC 9207 section 2.4)");
});

test("the legitimate server's code never reaches the attacker's token endpoint", () => {
	// The user chose the attacker's server; the attacker bounced them to the legitimate one.
	const flow = { issuer: attacker.issuer, state: "a1b2c3" };
	const result = readAuthorizationResponse(
		servers,
		flow,
		new URLSearchParams({ code: "c-legitimate", state: "a1b2c3", iss: legitimate.issuer }),
	);
	assert.equal(
		result.ok,
		false,
		`mix-up: a response from ${legitimate.issuer} for a flow sent to ${attacker.issuer} must be refused, or the code goes to ${attacker.tokenEndpoint} (RFC 9207 section 2.4)`,
	);
});
