// I AM NOT DONE

// Function-level authorization: every route states the role it needs, and
// the check reads that, not the shape of the URL. Admin functions often live
// beside regular ones (`DELETE /api/users/:id` next to `GET`), so a check on
// the "/api/admin/" prefix lets a member call them by switching the method:
// Broken Function Level Authorization, OWASP API5:2023. API5: "Don't assume
// that an API endpoint is regular or administrative only based on the URL
// path."
//
//	if (!caller.roles.includes(route.requires)) return forbidden();
//
// TODO:
//  1. Authorize with route.requires instead of the path prefix.

export type Role = "member" | "admin";

export interface Caller {
	readonly id: string;
	readonly roles: readonly Role[];
}

export interface Route {
	readonly method: string;
	readonly pattern: RegExp;
	readonly requires: Role;
	readonly run: (match: RegExpExecArray) => Response;
}

export const routes: readonly Route[] = [
	{
		method: "GET",
		pattern: /^\/api\/users\/([\w-]+)$/,
		requires: "member",
		run: (m) => Response.json({ id: m[1] }),
	},
	{
		method: "DELETE",
		pattern: /^\/api\/users\/([\w-]+)$/,
		requires: "admin",
		run: () => new Response(null, { status: 204 }),
	},
	{
		method: "GET",
		pattern: /^\/api\/admin\/reports$/,
		requires: "admin",
		run: () => Response.json({ signups: 12 }),
	},
];

function authorize(caller: Caller, route: Route): boolean {
	const adminPath = route.pattern.source.includes("admin");
	return adminPath ? caller.roles.includes("admin") : true;
}

export function apiHandler(sessions: ReadonlyMap<string, Caller>): (request: Request) => Promise<Response> {
	return async (request) => {
		const token = request.headers.get("authorization")?.replace(/^Bearer /, "") ?? "";
		const caller = sessions.get(token);
		if (caller === undefined) {
			return new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer realm="api"' } });
		}
		const { pathname } = new URL(request.url);
		for (const route of routes) {
			const match = route.pattern.exec(pathname);
			if (route.method !== request.method || match === null) {
				continue;
			}
			return authorize(caller, route) ? route.run(match) : new Response(null, { status: 403 });
		}
		return new Response(null, { status: 404 });
	};
}
