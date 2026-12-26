// A certificate's key outlives its certificate: old servers get sold,
// backups leak. A CRL covers unexpired certificates only (RFC 5280 section
// 5: "A complete CRL lists all unexpired certificates, within its scope"),
// so after notAfter no CRL has to say the key was revoked. Only the time
// check refuses it. RFC 5280 section 4.1.2.5: the validity period runs
// "from notBefore through notAfter, inclusive", and 6.1.3 (a)(2) requires
// it to include the current time. verify() and checkIssued() never look at
// the time.
//
//	cert.validFromDate.getTime()  // notBefore, ms since the epoch
//
// TODO:
//  1. A certificate is checked against notBefore only. Check notAfter too,
//     with both bounds inclusive.
import type { X509Certificate } from "node:crypto";

function issuedBy(child: X509Certificate, issuer: X509Certificate): boolean {
	return issuer.ca && child.checkIssued(issuer) && child.verify(issuer.publicKey);
}

export function chainsTo(path: readonly X509Certificate[], root: X509Certificate, now: () => number): boolean {
	if (path.length === 0) return false;
	const at = now();
	const issuers = [...path.slice(1), root];
	return path.every((cert, i) => {
		const issuer = issuers[i];
		return issuer !== undefined && issuedBy(cert, issuer) && cert.validFromDate.getTime() <= at && at <= cert.validToDate.getTime();
	});
}
