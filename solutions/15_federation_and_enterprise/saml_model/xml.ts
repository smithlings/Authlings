// A model of a parsed SAML document, used by this chapter's SAML exercises.
// It is not XML-DSig. It keeps the parts the attacks need: elements found by
// name anywhere in the tree (XPath "//"), elements found by ID, and a
// signature in two stages. The DigestValue is a hash of the referenced
// element, and the SignatureValue signs the SignedInfo that holds that
// DigestValue (W3C XML Signature section 3.1). serialize() stands in for
// Exclusive Canonicalization.

export interface XmlElement {
	readonly name: string;
	readonly attrs: Readonly<Record<string, string>>;
	readonly children: readonly XmlNode[];
}

export type XmlNode = XmlElement | string;

export function el(name: string, attrs: Record<string, string> = {}, ...children: XmlNode[]): XmlElement {
	return { name, attrs, children };
}

function escapeText(text: string): string {
	return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

/** Deterministic text for a node: attributes sorted by name, text escaped. */
export function serialize(node: XmlNode): string {
	if (typeof node === "string") return escapeText(node);
	const attrs = Object.keys(node.attrs)
		.sort()
		.map((key) => ` ${key}="${escapeText(node.attrs[key] ?? "")}"`)
		.join("");
	return `<${node.name}${attrs}>${node.children.map(serialize).join("")}</${node.name}>`;
}

/** Every element under root, root included, in document order. */
export function descendants(root: XmlElement): XmlElement[] {
	const out: XmlElement[] = [root];
	for (const node of root.children) {
		if (typeof node !== "string") out.push(...descendants(node));
	}
	return out;
}

/** Like the XPath //name: every element with this name, anywhere, in document order. */
export function findAll(root: XmlElement, name: string): XmlElement[] {
	return descendants(root).filter((element) => element.name === name);
}

/** Like the XPath //*[@ID=$id]: every element with this ID attribute. */
export function findById(root: XmlElement, id: string): XmlElement[] {
	return descendants(root).filter((element) => element.attrs.ID === id);
}

/** Like the XPath ./name: the first direct child with this name. */
export function child(parent: XmlElement, name: string): XmlElement | undefined {
	for (const node of parent.children) {
		if (typeof node !== "string" && node.name === name) return node;
	}
	return undefined;
}

/** The text directly inside an element. */
export function text(element: XmlElement | undefined): string {
	if (element === undefined) return "";
	return element.children.filter((node): node is string => typeof node === "string").join("");
}

/** The enveloped-signature transform: the element without its own ds:Signature children. */
export function withoutSignature(element: XmlElement): XmlElement {
	return { ...element, children: element.children.filter((node) => typeof node === "string" || node.name !== "ds:Signature") };
}

/** The base64 SHA-256 digest of an element after the enveloped-signature transform. */
export async function digestOf(element: XmlElement): Promise<string> {
	const bytes = new TextEncoder().encode(serialize(withoutSignature(element)));
	return Buffer.from(await crypto.subtle.digest("SHA-256", bytes)).toString("base64");
}

/** Checks a base64 Ed25519 SignatureValue over a serialized SignedInfo element. */
export async function signedInfoValid(signedInfo: XmlElement, signatureValue: string, publicKey: CryptoKey): Promise<boolean> {
	const data = new TextEncoder().encode(serialize(signedInfo));
	return crypto.subtle.verify("Ed25519", publicKey, Buffer.from(signatureValue, "base64"), data);
}

/** What an IdP does: append a ds:Signature that covers element by its ID. */
export async function signElement(element: XmlElement, privateKey: CryptoKey): Promise<XmlElement> {
	const id = element.attrs.ID;
	if (id === undefined) throw new TypeError(`${element.name} has no ID to reference`);
	const reference = el("ds:Reference", { URI: `#${id}` }, el("ds:DigestValue", {}, await digestOf(element)));
	const signedInfo = el("ds:SignedInfo", {}, reference);
	const value = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(serialize(signedInfo)));
	const signature = el("ds:Signature", {}, signedInfo, el("ds:SignatureValue", {}, Buffer.from(value).toString("base64")));
	return { ...element, children: [...element.children, signature] };
}

export interface AssertionFields {
	id: string;
	issuer: string;
	nameId: string;
	audience: string;
	recipient: string;
	notOnOrAfter: string;
	inResponseTo?: string;
}

/** An unsigned saml:Assertion with a bearer subject confirmation (SAML Profiles section 4.1.4.2). */
export function assertion(fields: AssertionFields): XmlElement {
	const data: Record<string, string> = { NotOnOrAfter: fields.notOnOrAfter, Recipient: fields.recipient };
	if (fields.inResponseTo !== undefined) data.InResponseTo = fields.inResponseTo;
	return el(
		"saml:Assertion",
		{ ID: fields.id },
		el("saml:Issuer", {}, fields.issuer),
		el(
			"saml:Subject",
			{},
			el("saml:NameID", {}, fields.nameId),
			el("saml:SubjectConfirmation", { Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer" }, el("saml:SubjectConfirmationData", data)),
		),
		el(
			"saml:Conditions",
			{ NotOnOrAfter: fields.notOnOrAfter },
			el("saml:AudienceRestriction", {}, el("saml:Audience", {}, fields.audience)),
		),
	);
}

/** A samlp:Response around one or more assertions. */
export function response(id: string, ...assertions: XmlElement[]): XmlElement {
	return el("samlp:Response", { ID: id }, ...assertions);
}

/** The NameID text of an assertion. */
export function nameIdOf(assertionElement: XmlElement): string {
	return text(child(child(assertionElement, "saml:Subject") ?? el("none"), "saml:NameID"));
}
