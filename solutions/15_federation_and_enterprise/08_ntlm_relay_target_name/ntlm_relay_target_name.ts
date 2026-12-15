// In NTLM relay an attacker lets a victim authenticate to the attacker's
// host, forwards the real server's challenge to the victim, and passes the
// victim's response back to the real server (MITRE ATT&CK T1557.001). The
// response is valid, because the server's own challenge went into it. What
// differs is the target the client believed it was talking to: the NTLMv2
// blob carries it. MS-NLMP section 2.2.2.1: MsvAvTargetName is "The SPN of
// the target server." The toy response below is HMAC-SHA-256 where real
// NTLMv2 uses HMAC-MD5, with the same inputs: challenge and blob.
//
//	message.targetName   // "cifs/attacker.invalid" when alice connected to the attacker
//
// TODO:
//  1. Refuse a message whose targetName is not one of the server's own SPNs,
//     after the response check.
import { createHmac, timingSafeEqual } from "node:crypto";

export interface AuthenticateMessage {
	user: string;
	targetName: string; // MsvAvTargetName, inside the blob the response covers
	response: string; // hex
}

export interface NtlmServer {
	spns: readonly string[];
	userKeys: ReadonlyMap<string, Buffer>;
}

export function ntlmResponse(userKey: Buffer, serverChallenge: Buffer, targetName: string): string {
	return createHmac("sha256", userKey).update(serverChallenge).update(targetName).digest("hex");
}

/** The user a server accepts for this challenge, or null. */
export function acceptAuthenticate(server: NtlmServer, serverChallenge: Buffer, message: AuthenticateMessage): string | null {
	const userKey = server.userKeys.get(message.user);
	if (userKey === undefined) return null;
	const expected = Buffer.from(ntlmResponse(userKey, serverChallenge, message.targetName), "hex");
	const given = Buffer.from(message.response, "hex");
	if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
	if (!server.spns.includes(message.targetName)) return null;
	return message.user;
}
