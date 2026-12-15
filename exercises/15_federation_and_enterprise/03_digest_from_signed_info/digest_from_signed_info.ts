// I AM NOT DONE

// A signature has two stages: the SignatureValue signs the SignedInfo, and
// the SignedInfo holds the DigestValue of the signed element. ruby-saml
// (CVE-2024-45409) searched the whole document for the
// DigestValue, so an attacker put theirs first, with the digest of an edited
// assertion. CVE-2025-25291 and CVE-2025-25292 broke the same link through
// parser differences. GitHub Security Lab: "What you actually want is a
// direct connection between the hashed content, the hash, and the
// signature." The DigestValue to compare is a child of the Reference:
//
//	child(reference, "ds:DigestValue")   // ./ds:DigestValue, not //ds:DigestValue
//
// TODO:
//  1. Read the DigestValue from inside the Reference of the SignedInfo that
//     the signature verified.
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
	const digest = text(findAll(doc, "ds:DigestValue")[0]);
	if (digest !== (await digestOf(referenced))) return null;
	return nameIdOf(referenced);
}
