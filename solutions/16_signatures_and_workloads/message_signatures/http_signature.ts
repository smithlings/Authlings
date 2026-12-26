// RFC 9421 helpers shared by 01 to 03 and 09 in this chapter. They cover the
// part of the RFC these exercises need: one signature per message, covered
// components that are plain names, hmac-sha256, and integer or string
// parameters. Not for production; use a library that parses Structured
// Fields (RFC 8941) in full.

import { Buffer } from "node:buffer";
import crypto from "node:crypto";

export interface SignatureInput {
	label: string;
	components: string[];
	params: Record<string, string | number>;
	/** The Signature-Input member after the label: the inner list and its parameters. */
	paramsText: string;
}

/** The value of a covered component, or undefined when the message has none (RFC 9421 sections 2.1 and 2.2). */
export function componentValue(request: Request, name: string): string | undefined {
	const url = new URL(request.url);
	switch (name) {
		case "@method":
			return request.method;
		case "@authority":
			return url.host;
		case "@path":
			return url.pathname;
		default: {
			if (name.startsWith("@")) return undefined;
			const value = request.headers.get(name);
			return value === null ? undefined : value.trim();
		}
	}
}

/** Parses `label=("a" "b");created=1;keyid="k"`. Anything it does not understand yields undefined. */
export function parseSignatureInput(header: string | null): SignatureInput | undefined {
	const match = /^([a-z][a-z0-9_-]*)=(\(((?:"[^"]+"(?: |(?=\)))?)*)\)((?:;[a-z][a-z0-9_-]*=(?:"[^"]*"|\d+))*))$/.exec(header ?? "");
	if (!match) return undefined;
	const [, label = "", paramsText = "", inner = "", rest = ""] = match;
	const params: Record<string, string | number> = {};
	for (const parameter of rest.matchAll(/;([a-z][a-z0-9_-]*)=(?:"([^"]*)"|(\d+))/g)) {
		const [, name = "", text, digits] = parameter;
		params[name] = text ?? Number(digits);
	}
	return { label, components: [...inner.matchAll(/"([^"]+)"/g)].map((component) => component[1] ?? ""), params, paramsText };
}

/** The bytes of `label=:base64:` in a Signature header. */
export function parseSignature(header: string | null, label: string): Uint8Array<ArrayBuffer> | undefined {
	const match = /^([a-z][a-z0-9_-]*)=:([A-Za-z0-9+/]+={0,2}):$/.exec(header ?? "");
	return match && match[1] === label ? new Uint8Array(Buffer.from(match[2] ?? "", "base64")) : undefined;
}

/** The signature base (RFC 9421 section 2.5), or undefined when a covered component cannot be derived. */
export function signatureBase(request: Request, input: SignatureInput): string | undefined {
	const lines: string[] = [];
	for (const name of input.components) {
		const value = componentValue(request, name);
		if (value === undefined || input.components.indexOf(name) !== input.components.lastIndexOf(name)) return undefined;
		lines.push(`"${name}": ${value}`);
	}
	lines.push(`"@signature-params": ${input.paramsText}`);
	return lines.join("\n");
}

/** `sha-256=:base64:`, the Content-Digest field value of RFC 9530 section 2 for a body. */
export function contentDigest(body: string | Uint8Array): string {
	return `sha-256=:${crypto.createHash("sha256").update(body).digest("base64")}:`;
}

export interface SignOptions {
	label?: string;
	components: readonly string[];
	keyid: string;
	created: number;
	nonce?: string;
}

export interface MessageInit {
	method: string;
	headers: Record<string, string>;
	body?: string;
}

/** A request signed with hmac-sha256 (RFC 9421 section 3.3.3). */
export async function signRequest(url: string, init: MessageInit, key: CryptoKey, options: SignOptions): Promise<Request> {
	const label = options.label ?? "sig1";
	const list = `(${options.components.map((name) => `"${name}"`).join(" ")})`;
	const nonce = options.nonce === undefined ? "" : `;nonce="${options.nonce}"`;
	const paramsText = `${list};created=${options.created};keyid="${options.keyid}"${nonce}`;
	const unsigned = new Request(url, init);
	const base = signatureBase(unsigned, { label, components: [...options.components], params: {}, paramsText });
	if (base === undefined) throw new Error("a covered component is missing from the message");
	const mac = Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(base)));
	return new Request(url, {
		...init,
		headers: { ...init.headers, "signature-input": `${label}=${paramsText}`, signature: `${label}=:${mac.toString("base64")}:` },
	});
}
