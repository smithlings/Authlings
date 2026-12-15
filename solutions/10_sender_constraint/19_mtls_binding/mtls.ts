// Certificate-bound tokens are the other sender constraint: the token's `cnf`
// holds a hash of the client's TLS certificate, and the resource server
// compares it with the certificate of the connection (the TLS handshake).
//
// Attack: a client-supplied header. Certificates are public, so a request
// that says `X-Client-Cert: <the victim's certificate>` passes a check that
// reads the header from the sender. RFC 8705 section 3: "The protected
// resource MUST obtain, from its TLS implementation layer, the client
// certificate used for mutual TLS", and on mismatch the request is rejected
// "using an HTTP 401 status code and the "invalid_token" error code".
//
//	createHash("sha1").update(bytes).digest("hex")  // the shape only
//
// TODO: choose the values below.
//  1. confirmationMember, hash, digestOf, encoding: the cnf member and its
//     value, per section 3.1.
//  2. validateChain: section 6.2 on trust chains for this use of mutual TLS.
//  3. certificateWhenAppTerminatesTls, certificateBehindYourTerminator,
//     tlsEndsAtCdnYouDoNotRun: where the certificate comes from (6.5).
//  4. mismatchResponse: what the resource server answers on a mismatch.
export const mtls: {
	confirmationMember: string;
	hash: "sha1" | "sha256" | "sha512";
	digestOf: "der-certificate" | "pem-text" | "public-key";
	encoding: "hex" | "base64" | "base64url" | "base64url-padded";
	validateChain: boolean;
	certificateWhenAppTerminatesTls: "tls-peer-certificate" | "client-supplied-header";
	certificateBehindYourTerminator: "client-supplied-header" | "header-set-by-terminator-client-copy-stripped";
	tlsEndsAtCdnYouDoNotRun: "mtls" | "dpop";
	mismatchResponse: { status: number; error: string };
} = {
	confirmationMember: "x5t#S256",
	hash: "sha256",
	digestOf: "der-certificate",
	encoding: "base64url",
	validateChain: false,
	certificateWhenAppTerminatesTls: "tls-peer-certificate",
	certificateBehindYourTerminator: "header-set-by-terminator-client-copy-stripped",
	tlsEndsAtCdnYouDoNotRun: "dpop",
	mismatchResponse: { status: 401, error: "invalid_token" },
};
