// I AM NOT DONE

// A server certificate names its hosts in the subjectAltName extension, as
// typed dNSName entries a CA has validated. The subject Common Name is free
// text, so reading a host from it trusts text nobody checked as a DNS name
// (null-prefix CNs such as "www.example.com\0.attacker.invalid",
// CVE-2009-2408). RFC 9525 section 2: "The Common Name RDN MUST NOT be used
// to identify a service". Node's subjectAltName is one string:
//
//	cert.subjectAltName  // "DNS:www.example.com, DNS:api.example.com"
//	cert.subject         // "O=Example\nCN=www.example.com"
//
// TODO:
//  1. Make presentedDnsNames read only the SAN. A certificate without a SAN
//     presents no DNS names, whatever its CN says.
import type { X509Certificate } from "node:crypto";

export function presentedDnsNames(cert: X509Certificate): string[] {
	const san = cert.subjectAltName;
	if (san === undefined) {
		const cn = /^CN=(.*)$/m.exec(cert.subject)?.[1];
		return cn === undefined ? [] : [cn];
	}
	// Node quotes values that contain separators (the CVE-2021-44532 fix).
	// No DNS name a CA issues needs one, so a quoted list presents nothing.
	if (san.includes('"')) return [];
	return san
		.split(", ")
		.filter((entry) => entry.startsWith("DNS:"))
		.map((entry) => entry.slice("DNS:".length));
}

// RFC 9525 section 6.3: labels compare as case-insensitive ASCII.
export function matchesHost(cert: X509Certificate, host: string): boolean {
	const wanted = host.toLowerCase();
	return presentedDnsNames(cert).some((name) => name.toLowerCase() === wanted);
}
