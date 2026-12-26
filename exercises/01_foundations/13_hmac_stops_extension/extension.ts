// The attack from the last exercise, solved and kept here so this exercise
// can run it. It takes a tag for sha256(secret + message) and returns a
// longer message with a tag that verifies, without knowing the secret.
import { concat, padding, sha256Resume } from "./sha256.ts";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

export interface Forgery {
	readonly message: Uint8Array;
	readonly tag: string;
}

export function extend(message: Uint8Array, tag: string, secretLength: number, suffix: string): Forgery {
	const glue = padding(secretLength + message.length);
	const processed = secretLength + message.length + glue.length;
	const resumed = sha256Resume(Buffer.from(tag, "hex"), processed, utf8(suffix));
	return { message: concat(message, glue, utf8(suffix)), tag: Buffer.from(resumed).toString("hex") };
}
