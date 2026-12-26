import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { type AuthenticateMessage, acceptAuthenticate, type NtlmServer, ntlmResponse } from "./ntlm_relay_target_name.ts";

export const shipped_failure = "a response computed for another target must be refused";

const aliceKey = randomBytes(16);
const server: NtlmServer = { spns: ["cifs/files.example.com", "HTTP/files.example.com"], userKeys: new Map([["alice", aliceKey]]) };

// A client answers a challenge for the host it believes it connected to.
function clientAnswers(challenge: Buffer, connectedTo: string): AuthenticateMessage {
	return { user: "alice", targetName: connectedTo, response: ntlmResponse(aliceKey, challenge, connectedTo) };
}

test("regression check: alice authenticates to the server she meant", () => {
	const challenge = randomBytes(8);
	assert.equal(acceptAuthenticate(server, challenge, clientAnswers(challenge, "cifs/files.example.com")), "alice");
});

test("regression check: a wrong response is refused", () => {
	const challenge = randomBytes(8);
	const message = { ...clientAnswers(challenge, "cifs/files.example.com"), response: "00".repeat(32) };
	assert.equal(acceptAuthenticate(server, challenge, message), null);
});

test("a response alice computed for the attacker's host is refused by the real server", () => {
	// The attacker asks the real server for a challenge, hands it to alice as
	// its own, and forwards what alice answers.
	const relayed = randomBytes(8);
	const aliceToAttacker = clientAnswers(relayed, "cifs/attacker.invalid");
	assert.equal(
		acceptAuthenticate(server, relayed, aliceToAttacker),
		null,
		"a response computed for another target must be refused: the target name inside it is not one of this server's SPNs (MS-NLMP section 2.2.2.1)",
	);
});
