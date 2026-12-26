// I AM NOT DONE

// A service provider's assertion consumer ties three chapters together, and
// it is broken in three places.
//  - SAML Core section 5.4.2: use the element the signature covers, not the
//    first saml:Assertion in the document (exercise 02).
//  - OpenID Connect Core section 5.7: the account key is the issuer and the
//    subject together, because "sub" is unique only within an issuer (chapter
//    09). A NameID is the same: two IdPs can both say alice@example.com.
//  - A session id made before login must not survive it (session fixation,
//    chapter 05); the cookie is __Host- prefixed (RFC 6265bis section 4.1.3).
//
// TODO:
//  1. Read the NameID from the element verifySignedElement returned.
//  2. Key the account by the issuer that verified plus the NameID.
//  3. Issue a new session id at login and end the one the browser sent.
import { randomUUID } from "node:crypto";
import { conditionsHold, type Expected, verifySignedElement } from "../saml_model/verify.ts";
import { findAll, nameIdOf, type XmlElement } from "../saml_model/xml.ts";

export interface TrustedIdp {
	issuer: string;
	key: CryptoKey;
}

export interface ServiceProvider {
	idps: readonly TrustedIdp[];
	accounts: Map<string, string>;
	sessions: Set<string>; // ids of live sessions, including ones the browser holds before login
	expected: Expected;
}

export interface LoginResult {
	accountId: string;
	sessionId: string;
	setCookie: string;
}

export async function consumeResponse(
	sp: ServiceProvider,
	doc: XmlElement,
	preLoginSessionId: string | undefined,
): Promise<LoginResult | null> {
	for (const idp of sp.idps) {
		const assertion = await verifySignedElement(doc, idp.key);
		if (assertion === null || !conditionsHold(assertion, sp.expected)) continue;
		const first = findAll(doc, "saml:Assertion")[0];
		if (first === undefined) return null;
		const nameId = nameIdOf(first);
		let accountId = sp.accounts.get(nameId);
		if (accountId === undefined) {
			accountId = `account-${sp.accounts.size + 1}`;
			sp.accounts.set(nameId, accountId);
		}
		const sessionId = preLoginSessionId ?? randomUUID();
		sp.sessions.add(sessionId);
		return { accountId, sessionId, setCookie: `__Host-session=${sessionId}; Path=/; Secure; HttpOnly; SameSite=Lax` };
	}
	return null;
}
