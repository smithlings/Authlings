// An authorization server caches each client's metadata, and the client
// decides how long with Cache-Control. A year-long max-age keeps old
// redirect_uris and keys alive after the operator replaced them, and
// max-age=0 turns every authorization request into a fetch the client can
// use to hammer the server. draft-ietf-oauth-client-id-metadata-document-03
// section 6.2: "The authorization server SHOULD enforce a maximum effective
// cache duration regardless of the cache directives in the response", and may
// fetch "less often than requested by the cache headers". Error responses
// and malformed documents "MUST NOT" be cached.
//
//	Math.min(Math.max(maxAge, MIN_SECONDS), MAX_SECONDS);
//
// TODO:
//  1. Keep every entry for at least MIN_SECONDS and at most MAX_SECONDS,
//     whatever max-age says.

export const MIN_SECONDS = 300;
export const MAX_SECONDS = 86_400;

export type Document = Record<string, unknown>;

export interface MetadataCache {
	/** The client's metadata from the cache, or fetched when the entry is missing or stale. */
	get(url: string): Promise<Document | undefined>;
}

function maxAge(response: Response): number | undefined {
	const match = /(?:^|,)\s*max-age\s*=\s*(\d+)\s*(?:,|$)/i.exec(response.headers.get("cache-control") ?? "");
	return match?.[1] === undefined ? undefined : Number(match[1]);
}

export function createMetadataCache(fetchDocument: (url: string) => Promise<Response>, now: () => number): MetadataCache {
	const entries = new Map<string, { document: Document; expiresAt: number }>();
	return {
		async get(url) {
			const cached = entries.get(url);
			if (cached !== undefined && now() < cached.expiresAt) return cached.document;
			entries.delete(url);
			const response = await fetchDocument(url);
			// Errors and unreadable documents are returned to the caller as a failure, never stored.
			if (response.status !== 200) return undefined;
			let document: unknown;
			try {
				document = await response.json();
			} catch {
				return undefined;
			}
			if (typeof document !== "object" || document === null || Array.isArray(document)) return undefined;
			const seconds = Math.min(Math.max(maxAge(response) ?? MIN_SECONDS, MIN_SECONDS), MAX_SECONDS);
			entries.set(url, { document: document as Document, expiresAt: now() + seconds * 1000 });
			return document as Document;
		},
	};
}
