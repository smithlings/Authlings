import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { AP_AUTHENTICATOR, CLOCK_SKEW_MS, makeAuthenticator, newKey, seal, TICKET, type TicketPart } from "../kerberos_model/kerberos.ts";
import { acceptApRequest } from "./kerberos_authenticator.ts";

export const shipped_failure = "a ticket without an authenticator sealed in its session key must be refused";

const clock = createClock(Date.UTC(2026, 11, 1, 12));
const serviceKey = newKey();
const alice = "alice@EXAMPLE.COM";

// The service ticket the KDC gave alice, which an attacker copies off the wire.
const sessionKey = newKey();
const part: TicketPart = { client: alice, groups: [], sessionKey: sessionKey.toString("base64"), endTime: clock.now() + 3_600_000 };
const ticket = seal(serviceKey, TICKET, part);

test("regression check: a ticket with alice's authenticator is accepted", () => {
	const authenticator = makeAuthenticator(sessionKey, AP_AUTHENTICATOR, alice, clock.now());
	assert.equal(acceptApRequest(serviceKey, { ticket, authenticator }, clock.now()), alice);
});

test("a captured ticket with an authenticator the attacker made is refused", () => {
	const authenticator = makeAuthenticator(newKey(), AP_AUTHENTICATOR, alice, clock.now());
	assert.equal(
		acceptApRequest(serviceKey, { ticket, authenticator }, clock.now()),
		null,
		"a ticket without an authenticator sealed in its session key must be refused (RFC 4120 section 1.1)",
	);
});

test("a captured ticket with no authenticator at all is refused", () => {
	assert.equal(
		acceptApRequest(serviceKey, { ticket, authenticator: "" }, clock.now()),
		null,
		"the ticket alone proves nothing (RFC 4120 section 1.1)",
	);
});

test("an authenticator for another client is refused", () => {
	const authenticator = makeAuthenticator(sessionKey, AP_AUTHENTICATOR, "bob@EXAMPLE.COM", clock.now());
	assert.equal(
		acceptApRequest(serviceKey, { ticket, authenticator }, clock.now()),
		null,
		"the authenticator's client must be the ticket's client (RFC 4120 section 3.2.3)",
	);
});

test("an authenticator older than the clock skew is refused", () => {
	const authenticator = makeAuthenticator(sessionKey, AP_AUTHENTICATOR, alice, clock.now());
	clock.advance(CLOCK_SKEW_MS + 1);
	assert.equal(
		acceptApRequest(serviceKey, { ticket, authenticator }, clock.now()),
		null,
		"an authenticator outside the allowable clock skew is refused (RFC 4120 section 3.2.3)",
	);
});
