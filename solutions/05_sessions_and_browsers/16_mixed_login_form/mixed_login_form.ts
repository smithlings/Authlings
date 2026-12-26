// A login form has to survive the browser around it. The app below checks
// passwords as chapters 01 and 02 taught, and has three holes from this chapter.
// OWASP CSRF Prevention Cheat Sheet: "Login CSRF can be mitigated by creating
// pre-sessions (sessions before a user is authenticated) and including tokens
// in login form." RFC 6265bis section 8.4: avoid "session fixation". NIST SP
// 800-63B-4 section 5.1: "Secrets are erased or invalidated by the session
// subject when the subscriber logs out."
//
//	if (found !== undefined) sessions.delete(found.id);
//
// TODO:
//  1. In POST /login, refuse with 403 unless the form's csrf field equals the
//     token of the pre-login session the cookie points at.
//  2. After the password check, delete the pre-login session and issue a new ID.
//  3. In POST /logout, delete the session on the server.
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

const idleMs = 60 * 60 * 1000;
const absoluteMs = 24 * idleMs;
const attributes = "Path=/; Secure; HttpOnly; SameSite=Lax";

interface Session {
	user: string | undefined;
	csrf: string;
	createdAt: number;
	lastSeen: number;
}

const salt = randomBytes(16);
const records = new Map([
	["alice", scryptSync("pw-alice", salt, 32)],
	["mallory", scryptSync("pw-mallory", salt, 32)],
]);

function passwordMatches(username: string, password: string): boolean {
	const expected = records.get(username) ?? scryptSync("no such user", salt, 32);
	const matches = timingSafeEqual(scryptSync(password, salt, 32), expected);
	return matches && records.has(username);
}

function readCookie(request: Request, name: string): string | undefined {
	for (const part of (request.headers.get("cookie") ?? "").split("; ")) {
		const index = part.indexOf("=");
		if (part.slice(0, index) === name) return part.slice(index + 1);
	}
	return undefined;
}

export function createApp(now: () => number): Handler {
	const sessions = new Map<string, Session>();

	function issue(user: string | undefined): { id: string; session: Session } {
		const id = crypto.randomUUID();
		const session = { user, csrf: crypto.randomUUID(), createdAt: now(), lastSeen: now() };
		sessions.set(id, session);
		return { id, session };
	}

	function find(request: Request): { id: string; session: Session } | undefined {
		const id = readCookie(request, "__Host-session") ?? "";
		const session = sessions.get(id);
		if (session === undefined) return undefined;
		if (now() - session.lastSeen >= idleMs || now() - session.createdAt >= absoluteMs) {
			sessions.delete(id);
			return undefined;
		}
		session.lastSeen = now();
		return { id, session };
	}

	function cookieFor(id: string): Headers {
		return new Headers({ "set-cookie": `__Host-session=${id}; ${attributes}` });
	}

	return async (request) => {
		const url = new URL(request.url);
		const found = find(request);
		if (request.method === "GET" && url.pathname === "/login") {
			const current = found ?? issue(undefined);
			const headers = found === undefined ? cookieFor(current.id) : new Headers();
			const form = `<form method="post" action="/login"><input type="hidden" name="csrf" value="${current.session.csrf}"></form>`;
			return new Response(form, { headers });
		}
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			if (found === undefined || form.get("csrf") !== found.session.csrf) return new Response("refused", { status: 403 });
			if (!passwordMatches(form.get("username") ?? "", form.get("password") ?? "")) {
				return new Response("invalid username or password", { status: 401 });
			}
			if (found !== undefined) sessions.delete(found.id);
			const next = issue(form.get("username") ?? "");
			return new Response("signed in", { headers: cookieFor(next.id) });
		}
		if (request.method === "POST" && url.pathname === "/logout") {
			if (found !== undefined) sessions.delete(found.id);
			return new Response("signed out", { headers: { "set-cookie": `__Host-session=; ${attributes}; Max-Age=0` } });
		}
		if (url.pathname === "/me") {
			const user = found?.session.user;
			return user === undefined ? new Response("anonymous", { status: 401 }) : new Response(user);
		}
		return new Response("not found", { status: 404 });
	};
}
