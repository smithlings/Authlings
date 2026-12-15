// A database column that holds only a hash cannot say how it was made, so
// raising the cost or changing the algorithm means guessing per row. A PHC
// string keeps algorithm, version, parameters, salt and hash in one value.
// NIST SP 800-63B-4 asks for it: "A reference to the password hashing scheme
// used, including the cost factor, SHOULD be stored for each password". The
// C2SP phc-strings text defines the encoding: B64 is base64 "except that the
// padding `=` signs are omitted", and Argon2 parameters appear in "m,t,p"
// order. Other libraries refuse a string with padding, so records you write
// must not have any.
//
//	$argon2id$v=19$m=65536,t=2,p=1$<salt, 22 characters>$<hash, 43 characters>
//
// TODO:
//  1. Make b64 leave the padding off, so encode matches the C2SP example.
export interface Argon2Phc {
	readonly memoryKiB: number;
	readonly passes: number;
	readonly parallelism: number;
	readonly salt: Buffer;
	readonly hash: Buffer;
}

function b64(bytes: Buffer): string {
	return bytes.toString("base64").replace(/=+$/, "");
}

export function encode(record: Argon2Phc): string {
	const { memoryKiB, passes, parallelism } = record;
	return `$argon2id$v=19$m=${memoryKiB},t=${passes},p=${parallelism}$${b64(record.salt)}$${b64(record.hash)}`;
}

const argon2id = /^\$argon2id\$v=19\$m=(\d{1,10}),t=(\d{1,10}),p=(\d{1,3})\$([A-Za-z0-9+/]{11,64})\$([A-Za-z0-9+/]{16,86})$/;

export function parse(text: string): Argon2Phc {
	const match = argon2id.exec(text);
	if (!match) throw new RangeError("not an Argon2id PHC string");
	return {
		memoryKiB: Number(match[1]),
		passes: Number(match[2]),
		parallelism: Number(match[3]),
		salt: Buffer.from(match[4] as string, "base64"),
		hash: Buffer.from(match[5] as string, "base64"),
	};
}
