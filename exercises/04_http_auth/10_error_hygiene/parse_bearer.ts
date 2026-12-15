// The parser from 05, solved.

const BEARER = /^bearer +([A-Za-z0-9._~+/-]+=*)$/i;

export function parseBearer(value: string): string | undefined {
	return BEARER.exec(value)?.[1];
}
