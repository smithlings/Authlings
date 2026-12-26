// I AM NOT DONE

// Verifying a signature proves something about one element, the one its
// Reference names. A service provider that then searches the document for
// "the assertion" can be handed another (XML Signature Wrapping, Somorovsky
// et al., USENIX Security 2012; fixed in ruby-saml for CVE-2024-45409).
// SAML Core 2.0 section 5.4.2: "Signatures MUST contain a single
// <ds:Reference> containing a same-document reference to the ID attribute
// value of the root element of the assertion or protocol message being
// signed". Read from the element you verified:
//
//	const referenced = findById(doc, id)[0];  // the element the Reference names
//
// TODO:
//  1. Return the NameID of the referenced element, not of the first
//     saml:Assertion in the document.
import { child, digestOf, findAll, findById, nameIdOf, signedInfoValid, text, type XmlElement } from "../saml_model/xml.ts";

export async function verifyResponse(doc: XmlElement, idpKey: CryptoKey): Promise<string | null> {
	const signature = findAll(doc, "ds:Signature")[0];
	const signedInfo = signature === undefined ? undefined : child(signature, "ds:SignedInfo");
	const reference = signedInfo === undefined ? undefined : child(signedInfo, "ds:Reference");
	if (signature === undefined || signedInfo === undefined || reference === undefined) return null;
	if (!(await signedInfoValid(signedInfo, text(child(signature, "ds:SignatureValue")), idpKey))) return null;
	const matches = findById(doc, (reference.attrs.URI ?? "").slice(1));
	const referenced = matches[0];
	if (matches.length !== 1 || referenced === undefined) return null;
	if (text(child(reference, "ds:DigestValue")) !== (await digestOf(referenced))) return null;
	const first = findAll(doc, "saml:Assertion")[0];
	return first === undefined ? null : nameIdOf(first);
}
