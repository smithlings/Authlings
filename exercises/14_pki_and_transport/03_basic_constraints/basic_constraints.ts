// I AM NOT DONE

// Anyone who holds a certificate holds a private key that can sign. If a
// verifier accepts a signature from any certificate in the chain, the owner
// of shop.example.org signs a certificate for www.example.com and the chain
// verifies (Microsoft CryptoAPI, CVE-2002-0862; Apple iOS, CVE-2011-0228).
// RFC 5280 section 6.1.4 (k): for every issuer, "verify that the
// basicConstraints extension is present and that cA is set to TRUE".
// node:crypto checks neither: verify() checks the signature, and
// checkIssued() compares names and refuses a keyUsage without keyCertSign,
// but a certificate with no basicConstraints and no keyUsage passes both.
//
//	intermediate.ca  // true: basicConstraints cA is set
//
// TODO:
//  1. In issuedBy, refuse an issuer that is not a CA.
import type { X509Certificate } from "node:crypto";

function issuedBy(child: X509Certificate, issuer: X509Certificate): boolean {
	return child.checkIssued(issuer) && child.verify(issuer.publicKey);
}

// path is [leaf, intermediate, ...], each issued by the next; the last is
// issued by root, the one certificate trusted out of band.
export function chainsTo(path: readonly X509Certificate[], root: X509Certificate): boolean {
	if (path.length === 0) return false;
	const issuers = [...path.slice(1), root];
	return path.every((cert, i) => {
		const issuer = issuers[i];
		return issuer !== undefined && issuedBy(cert, issuer);
	});
}
