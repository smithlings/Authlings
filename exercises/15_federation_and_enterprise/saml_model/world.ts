// Names and builders the SAML exercise tests share.
import { type AssertionFields, assertion, el, signElement, type XmlElement } from "./xml.ts";

export const IDP = "https://idp.example.com/metadata";
export const SP = "https://sp.example.com/metadata";
export const ACS = "https://sp.example.com/acs";
export const NOT_ON_OR_AFTER = "2026-12-01T12:05:00.000Z";

/** Assertion fields for a login of nameId at the SP, valid for five minutes from 2026-12-01T12:00:00Z. */
export function fields(id: string, nameId: string, extra: Partial<AssertionFields> = {}): AssertionFields {
	return { id, issuer: IDP, nameId, audience: SP, recipient: ACS, notOnOrAfter: NOT_ON_OR_AFTER, ...extra };
}

/** A signed assertion, as the IdP sends it. */
export async function signedAssertion(
	privateKey: CryptoKey,
	id: string,
	nameId: string,
	extra: Partial<AssertionFields> = {},
): Promise<XmlElement> {
	return signElement(assertion(fields(id, nameId, extra)), privateKey);
}

/** The same element with another NameID, and every other child, signature included, untouched. */
export function withNameId(element: XmlElement, nameId: string): XmlElement {
	const swap = (node: XmlElement | string): XmlElement | string => {
		if (typeof node === "string") return node;
		if (node.name === "saml:NameID") return el("saml:NameID", node.attrs, nameId);
		return { ...node, children: node.children.map(swap) };
	};
	return swap(element) as XmlElement;
}
