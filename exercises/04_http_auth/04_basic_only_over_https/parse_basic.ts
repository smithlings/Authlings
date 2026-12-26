// The parser from 02, solved.

export interface BasicCredentials {
	readonly userId: string;
	readonly password: string;
}

const BASIC = /^basic +([A-Za-z0-9+/]+={0,2})$/i;

export function parseBasic(header: string): BasicCredentials | undefined {
	const encoded = BASIC.exec(header)?.[1];
	if (encoded === undefined) return undefined;
	const decoded = Buffer.from(encoded, "base64").toString("utf8");
	const colon = decoded.indexOf(":");
	if (colon === -1) return undefined;
	return { userId: decoded.slice(0, colon), password: decoded.slice(colon + 1) };
}
