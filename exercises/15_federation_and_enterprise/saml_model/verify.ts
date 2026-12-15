// The checks a correct SAML service provider makes, for the exercises that
// need a working verifier beside the one they fix.
import { child, digestOf, findAll, findById, signedInfoValid, text, type XmlElement } from "./xml.ts";

/**
 * Verifies the first ds:Signature in the document and returns the element it
 * covers, or null. The Reference must point at an ID that occurs once, the
 * covered element must carry the signature as its own child, and the digest
 * comes from the verified SignedInfo (SAML Core section 5.4.2).
 */
export async function verifySignedElement(doc: XmlElement, publicKey: CryptoKey): Promise<XmlElement | null> {
	const signature = findAll(doc, "ds:Signature")[0];
	if (signature === undefined) return null;
	const signedInfo = child(signature, "ds:SignedInfo");
	if (signedInfo === undefined) return null;
	if (!(await signedInfoValid(signedInfo, text(child(signature, "ds:SignatureValue")), publicKey))) return null;
	const references = signedInfo.children.filter((node) => typeof node !== "string" && node.name === "ds:Reference");
	const reference = references[0];
	if (references.length !== 1 || typeof reference === "string" || reference === undefined) return null;
	const uri = reference.attrs.URI;
	if (uri === undefined || !uri.startsWith("#")) return null;
	const covered = findById(doc, uri.slice(1));
	const element = covered[0];
	if (covered.length !== 1 || element === undefined) return null;
	if (child(element, "ds:Signature") !== signature) return null;
	if (text(child(reference, "ds:DigestValue")) !== (await digestOf(element))) return null;
	return element;
}

export interface Expected {
	readonly audience: string;
	readonly recipient: string;
	readonly pending: Set<string>;
	readonly now: () => number;
}

/** Audience, Recipient, NotOnOrAfter and InResponseTo of a bearer assertion (SAML Profiles section 4.1.4.3). */
export function conditionsHold(element: XmlElement, expected: Expected): boolean {
	const conditions = child(element, "saml:Conditions");
	const audiences = findAll(element, "saml:Audience").map((audience) => text(audience));
	if (conditions === undefined || !audiences.includes(expected.audience)) return false;
	const data = findAll(element, "saml:SubjectConfirmationData")[0];
	if (data === undefined || data.attrs.Recipient !== expected.recipient) return false;
	if (!(expected.now() < Date.parse(data.attrs.NotOnOrAfter ?? ""))) return false;
	const inResponseTo = data.attrs.InResponseTo;
	return inResponseTo !== undefined && expected.pending.delete(inResponseTo);
}
