// Object-level authorization: after loading the record the client named,
// check that it belongs to the caller. A route that takes an id from the
// client and skips this lets anyone read anyone's records by changing the
// id: Broken Object Level Authorization, OWASP API1:2023. Checking the
// path's user id against the session is not that check. API1: "Comparing
// the user ID of the current session (e.g. by extracting it from the JWT
// token) with the vulnerable ID parameter isn't a sufficient solution".
//
//	const order = orders.get(orderId);
//	if (order === undefined || order.customerId !== caller) return notFound();
//
// Answer 404, not 403, so a caller cannot learn which ids exist.
//
// TODO:
//  1. Return 404 when the invoice's ownerId is not the session's user.

export interface Invoice {
	readonly id: string;
	readonly ownerId: string;
	readonly totalCents: number;
}

export interface Store {
	readonly sessions: ReadonlyMap<string, string>;
	readonly invoices: ReadonlyMap<string, Invoice>;
}

const route = /^\/users\/([\w-]+)\/invoices\/([\w-]+)$/;

export function invoiceHandler(store: Store): (request: Request) => Promise<Response> {
	return async (request) => {
		const token = request.headers.get("authorization")?.replace(/^Bearer /, "") ?? "";
		const caller = store.sessions.get(token);
		if (caller === undefined) {
			return new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer realm="billing"' } });
		}
		const match = route.exec(new URL(request.url).pathname);
		if (match === null || match[1] !== caller) {
			return new Response(null, { status: 404 });
		}
		const invoice = store.invoices.get(match[2] ?? "");
		if (invoice === undefined || invoice.ownerId !== caller) {
			return new Response(null, { status: 404 });
		}
		return Response.json(invoice);
	};
}
