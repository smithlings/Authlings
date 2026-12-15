import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import {
	createKdc,
	currentKrbtgt,
	grantServiceTicket,
	issueTgt,
	type Kdc,
	makeAuthenticator,
	newKey,
	seal,
	TGS_AUTHENTICATOR,
	TICKET,
} from "../kerberos_model/kerberos.ts";
import { respondToKrbtgtCompromise } from "./krbtgt_reset_twice.ts";

export const shipped_failure = "a golden ticket sealed with the stolen key must stop working";

const clock = createClock(Date.UTC(2026, 11, 1, 12));
const service = "cifs/files.example.com";

function buy(kdc: Kdc, tgt: { ticket: string; sessionKey: Buffer }, client: string): boolean {
	const authenticator = makeAuthenticator(tgt.sessionKey, TGS_AUTHENTICATOR, client, clock.now());
	return grantServiceTicket(kdc, tgt.ticket, authenticator, service, clock.now()) !== null;
}

function golden(stolen: Buffer): { ticket: string; sessionKey: Buffer } {
	const sessionKey = newKey();
	const part = {
		client: "administrator@EXAMPLE.COM",
		groups: ["Domain Admins"],
		sessionKey: sessionKey.toString("base64"),
		endTime: clock.now() + 36_000_000,
	};
	return { ticket: seal(stolen, TICKET, part), sessionKey };
}

test("regression check: before the reset the golden ticket works", () => {
	const kdc = createKdc([service]);
	assert.equal(buy(kdc, golden(currentKrbtgt(kdc)), "administrator@EXAMPLE.COM"), true);
});

test("a golden ticket sealed with the stolen key stops working after the response", () => {
	const kdc = createKdc([service]);
	const stolen = currentKrbtgt(kdc);
	respondToKrbtgtCompromise(kdc);
	assert.equal(
		buy(kdc, golden(stolen), "administrator@EXAMPLE.COM"),
		false,
		"a golden ticket sealed with the stolen key must stop working: the previous krbtgt key is still accepted after one reset (AD Forest Recovery, krbtgt reset)",
	);
});

test("regression check: a ticket from the new key keeps working", () => {
	const kdc = createKdc([service]);
	respondToKrbtgtCompromise(kdc);
	assert.equal(
		buy(kdc, issueTgt(kdc, "alice@EXAMPLE.COM", [], clock.now()), "alice@EXAMPLE.COM"),
		true,
		"the KDC still issues and accepts tickets in its current key",
	);
});
