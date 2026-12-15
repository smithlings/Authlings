// I AM NOT DONE

// A Client ID Metadata Document names its own client_id. Anyone can host a
// document that claims to be someone else's client_id and lists their own
// redirect_uris, and a registry that files the document under the name it
// claims lets the attacker overwrite the victim's entry, so the victim's
// authorization codes go to the attacker. draft-ietf-oauth-client-id-
// metadata-document-03 section 4: the document "MUST contain a client_id
// property whose value MUST match the Client Identifier URL, which MUST
// also match the URL that the authorization server used to fetch the
// document", compared "using simple string comparison".
//
//	document.client_id === url; // only === passes; startsWith and a parsed URL do not
//
// TODO:
//  1. In register, refuse a document whose client_id differs from the URL
//     it was fetched from, and file the client under that URL.

export interface Client {
	clientId: string;
	redirectUris: readonly string[];
}

export type FetchDocument = (url: string) => Promise<Record<string, unknown> | undefined>;

export interface Registry {
	/** Fetches and stores the client at url, or returns undefined when its document is not acceptable. */
	register(url: string): Promise<Client | undefined>;
	/** Whether redirectUri is registered for clientId, as an exact string (RFC 9700 section 2.1). */
	redirectUriAllowed(clientId: string, redirectUri: string): boolean;
}

// Section 4.1: no method based on a shared symmetric secret.
const SECRET_METHODS = new Set(["client_secret_basic", "client_secret_post", "client_secret_jwt"]);

function strings(value: unknown): string[] | undefined {
	return Array.isArray(value) && value.every((item) => typeof item === "string") ? (value as string[]) : undefined;
}

export function createRegistry(fetchDocument: FetchDocument): Registry {
	const clients = new Map<string, Client>();
	return {
		async register(url) {
			const document = await fetchDocument(url);
			if (document === undefined) return undefined;
			if (typeof document.client_id !== "string") return undefined;
			if ("client_secret" in document || "client_secret_expires_at" in document) return undefined;
			if (typeof document.token_endpoint_auth_method === "string" && SECRET_METHODS.has(document.token_endpoint_auth_method))
				return undefined;
			const redirectUris = strings(document.redirect_uris);
			if (redirectUris === undefined) return undefined;
			const client: Client = { clientId: document.client_id, redirectUris };
			clients.set(client.clientId, client);
			return client;
		},
		redirectUriAllowed(clientId, redirectUri) {
			return clients.get(clientId)?.redirectUris.includes(redirectUri) ?? false;
		},
	};
}
