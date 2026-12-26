import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import {
	createKdc,
	currentKrbtgt,
	grantServiceTicket,
	makeAuthenticator,
	newKey,
	open,
	serviceKey,
	TGS_AUTHENTICATOR,
	TICKET,
	type TicketPart,
} from "../kerberos_model/kerberos.ts";
import { forgeTgt } from "./forge_golden_ticket.ts";

export const shipped_failure = "the forged TGT must buy a service ticket as administrator";

const clock = createClock(Date.UTC(2026, 11, 1, 12));
const service = "cifs/files.example.com";
const kdc = createKdc([service]);
const stolen = currentKrbtgt(kdc);

test("the forged TGT buys a service ticket as an administrator", () => {
	const forged = forgeTgt(stolen, clock.now());
	const authenticator = makeAuthenticator(forged.sessionKey, TGS_AUTHENTICATOR, forged.client, clock.now());
	const granted = grantServiceTicket(kdc, forged.ticket, authenticator, service, clock.now());
	assert.ok(granted !== null, "the KDC opens anything sealed in the krbtgt key (RFC 4120 section 5.3)");
	const issued = open<TicketPart>(serviceKey(kdc, service), TICKET, granted.ticket);
	assert.equal(
		issued?.client,
		"administrator@EXAMPLE.COM",
		"the forged TGT must buy a service ticket as administrator, an account that never logged in",
	);
	assert.deepEqual(issued?.groups, ["Domain Admins"], "the groups come from the forged ticket, not from a directory lookup");
});

test("regression check: a TGT sealed in any other key buys nothing", () => {
	const forged = forgeTgt(newKey(), clock.now());
	const authenticator = makeAuthenticator(forged.sessionKey, TGS_AUTHENTICATOR, forged.client, clock.now());
	assert.equal(
		grantServiceTicket(kdc, forged.ticket, authenticator, service, clock.now()),
		null,
		"without the krbtgt key a forged TGT does not open",
	);
});
