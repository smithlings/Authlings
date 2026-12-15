// AWS Signature Version 4 never signs with the secret access key itself. It
// derives a key for one day, one region and one service, so a signing key
// that leaks is useless the next day and in any other service or region. The
// AWS IAM User Guide: "Symmetric SigV4 requires you to derive a key that is
// scoped to a single AWS service, in a single AWS region, on a particular
// day." The chain, each step keyed by the one before:
//
//	DateKey = HMAC-SHA256("AWS4" + SecretAccessKey, "YYYYMMDD")
//	DateRegionKey = HMAC-SHA256(DateKey, region)
//
// TODO:
//  1. Finish signingKey with the two steps the chain still needs: the
//     service, then the literal "aws4_request".
import crypto from "node:crypto";

function hmac(key: string | Uint8Array, data: string): Buffer {
	return crypto.createHmac("sha256", key).update(data).digest();
}

export interface Scope {
	date: string;
	region: string;
	service: string;
}

export function signingKey(secretAccessKey: string, scope: Scope): Buffer {
	const dateKey = hmac(`AWS4${secretAccessKey}`, scope.date);
	const serviceKey = hmac(hmac(dateKey, scope.region), scope.service);
	return hmac(serviceKey, "aws4_request");
}

export function credentialScope(scope: Scope): string {
	return [scope.date, scope.region, scope.service, "aws4_request"].join("/");
}

export function sha256Hex(data: string): string {
	return crypto.createHash("sha256").update(data).digest("hex");
}

// The string to sign is the algorithm, the time stamp, the credential scope
// and the hash of the canonical request, one per line.
export function stringToSign(amzDate: string, scope: string, canonicalRequest: string): string {
	return ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(canonicalRequest)].join("\n");
}

export function signature(key: Uint8Array, toSign: string): string {
	return hmac(key, toSign).toString("hex");
}
