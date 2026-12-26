// VERBATIM COPY from RFC 9421, "HTTP Message Signatures", Appendix B
// (https://www.rfc-editor.org/rfc/rfc9421#appendix-B). The RFC wraps long
// lines with a backslash (RFC 8792); here they are joined, nothing else is
// changed. The RFC calls these keys test material that MUST NOT be used for
// anything else (B.1).

/** B.1.5: test-shared-secret, 64 bytes in Base64. */
export const testSharedSecret = "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==";

/** B.1.4: test-key-ed25519, the public key as PEM. */
export const testKeyEd25519PublicPem = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=
-----END PUBLIC KEY-----`;

/** B.2: test-request. */
export const testRequest = {
	method: "POST",
	url: "https://example.com/foo?param=Value&Pet=dog",
	headers: {
		Host: "example.com",
		Date: "Tue, 20 Apr 2021 02:07:55 GMT",
		"Content-Type": "application/json",
		"Content-Digest": "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
		"Content-Length": "18",
	},
	body: '{"hello": "world"}',
};

export interface Vector {
	section: string;
	signatureInput: string;
	signatureBase: string;
	signature: string;
}

/** B.2.5: hmac-sha256 with test-shared-secret. */
export const b25: Vector = {
	section: "B.2.5",
	signatureInput: 'sig-b25=("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret"',
	signatureBase: `"date": Tue, 20 Apr 2021 02:07:55 GMT
"@authority": example.com
"content-type": application/json
"@signature-params": ("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret"`,
	signature: "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:",
};

/** B.2.6: ed25519 with test-key-ed25519. */
export const b26: Vector = {
	section: "B.2.6",
	signatureInput:
		'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
	signatureBase: `"date": Tue, 20 Apr 2021 02:07:55 GMT
"@method": POST
"@path": /foo
"@authority": example.com
"content-type": application/json
"content-length": 18
"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`,
	signature: "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
};
