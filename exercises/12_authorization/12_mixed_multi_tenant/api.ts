// I AM NOT DONE

// A multi-tenant project API with several rules in place: the bearer token
// is looked up by its SHA-256, so a leaked session table holds no usable
// tokens; the project must belong to the
// tenant in the URL and the caller must be a member of it (API1:2023);
// each route names its role (API5:2023); PATCH copies only `name`
// (API3:2023). One rule is wrong. A user who is admin in any tenant can sign
// up a tenant of their own for free, so a role means nothing outside the
// tenant that granted it.
//
//	const seat = seats.find((s) => s.org === org);
//
// TODO:
//  1. Find the one check that ignores which tenant the request is for, and
//     scope it to the request's tenant.

import { createHash } from "node:crypto";

export type Role = "member" | "admin";

export interface Membership {
	readonly tenant: string;
	readonly role: Role;
}

export interface Project {
	readonly id: string;
	readonly tenant: string;
	name: string;
}

export interface Store {
	readonly sessions: ReadonlyMap<string, string>;
	readonly memberships: ReadonlyMap<string, readonly Membership[]>;
	readonly projects: Map<string, Project>;
}

export function sessionKey(token: string): string {
	return createHash("sha256").update(token).digest("base64url");
}

const routes: readonly { method: string; requires: Role }[] = [
	{ method: "GET", requires: "member" },
	{ method: "PATCH", requires: "member" },
	{ method: "DELETE", requires: "admin" },
];

function status(code: number): Response {
	return new Response(null, { status: code });
}

export function projectApi(store: Store): (request: Request) => Promise<Response> {
	return async (request) => {
		const header = request.headers.get("authorization") ?? "";
		const token = /^Bearer ([\w-]+)$/.exec(header)?.[1];
		const userId = token === undefined ? undefined : store.sessions.get(sessionKey(token));
		if (userId === undefined) {
			return new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer realm="projects"' } });
		}
		const url = new URL(request.url);
		const tenant = url.hostname.split(".")[0] ?? "";
		const memberships = store.memberships.get(userId) ?? [];
		const membership = memberships.find((m) => m.tenant === tenant);
		const match = /^\/api\/projects\/([\w-]+)$/.exec(url.pathname);
		const project = match === null ? undefined : store.projects.get(match[1] ?? "");
		if (membership === undefined || project === undefined || project.tenant !== tenant) {
			return status(404);
		}
		const route = routes.find((r) => r.method === request.method);
		if (route === undefined) {
			return status(405);
		}
		const isAdmin = memberships.some((m) => m.role === "admin");
		if (route.requires === "admin" && !isAdmin) {
			return status(403);
		}
		if (request.method === "DELETE") {
			store.projects.delete(project.id);
			return status(204);
		}
		if (request.method === "PATCH") {
			const body = (await request.json()) as Record<string, unknown>;
			if (typeof body.name === "string") {
				project.name = body.name;
			}
		}
		return Response.json(project);
	};
}
