// A valid signature says the IdP issued the assertion. It does not say the
// assertion is for this service provider, for this moment, or for a login
// this service provider started. An unsolicited assertion injected into a
// browser logs the victim in as someone else (login CSRF). SAML Profiles
// 2.0 section 4.1.4.3: "Verify that the InResponseTo attribute in the bearer
// <SubjectConfirmationData> equals the ID of its original <AuthnRequest>
// message". The SP remembers the IDs it sent, and an answer uses one up
// (Set.delete returns true once):
//
//	data.attrs.InResponseTo   // the request ID the IdP says it answers, or undefined
//
// TODO:
//  1. Refuse an assertion whose InResponseTo is missing or is not the ID of
//     an AuthnRequest this SP sent and has not yet seen answered.
import { verifySignedElement } from "../saml_model/verify.ts";
import { findAll, nameIdOf, text, type XmlElement } from "../saml_model/xml.ts";

export interface Expected {
	audience: string;
	recipient: string;
	pending: Set<string>;
	now: () => number;
}

export async function consumeResponse(doc: XmlElement, idpKey: CryptoKey, expected: Expected): Promise<string | null> {
	const assertion = await verifySignedElement(doc, idpKey);
	if (assertion === null) return null;
	const audiences = findAll(assertion, "saml:Audience").map((audience) => text(audience));
	if (!audiences.includes(expected.audience)) return null;
	const data = findAll(assertion, "saml:SubjectConfirmationData")[0];
	if (data === undefined || data.attrs.Recipient !== expected.recipient) return null;
	if (!(expected.now() < Date.parse(data.attrs.NotOnOrAfter ?? ""))) return null;
	if (!expected.pending.delete(data.attrs.InResponseTo ?? "")) return null;
	return nameIdOf(assertion);
}
