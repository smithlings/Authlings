// A Kerberos ticket is sent in the clear, so anyone on the path can copy it.
// What proves the sender is the client is the authenticator, sealed in the
// session key that only the client and the service learn. A service that
// accepts the ticket alone accepts every captured ticket. RFC 4120 section
// 1.1: the ticket "might be intercepted and reused by an attacker,
// additional information is sent to prove that the message originated with
// the principal to whom the ticket was issued". The ticket opens with the
// service key, and holds the session key for the authenticator:
//
//	const proof = open<AuthenticatorPart>(sessionKey, AP_AUTHENTICATOR, apReq.authenticator);
//
// TODO:
//  1. Open the authenticator with the session key from the ticket.
//  2. Refuse it unless its client is the ticket's client and its ctime is
//     within CLOCK_SKEW_MS of now (RFC 4120 section 3.2.3).
import { AP_AUTHENTICATOR, type AuthenticatorPart, CLOCK_SKEW_MS, open, TICKET, type TicketPart } from "../kerberos_model/kerberos.ts";

export interface ApRequest {
	ticket: string;
	authenticator: string;
}

/** The client a service accepts, or null. */
export function acceptApRequest(serviceKey: Buffer, apReq: ApRequest, now: number): string | null {
	const ticket = open<TicketPart>(serviceKey, TICKET, apReq.ticket);
	if (ticket === null || now >= ticket.endTime) return null;
	const sessionKey = Buffer.from(ticket.sessionKey, "base64");
	const proof = open<AuthenticatorPart>(sessionKey, AP_AUTHENTICATOR, apReq.authenticator);
	if (proof === null || proof.client !== ticket.client) return null;
	if (Math.abs(now - proof.ctime) > CLOCK_SKEW_MS) return null;
	return ticket.client;
}
