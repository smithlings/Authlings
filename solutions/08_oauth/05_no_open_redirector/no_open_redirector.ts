// A client endpoint that redirects to any URL in a parameter is an exit for
// authorization codes. If the authorization server matches redirect URIs
// loosely, the attacker sets redirect_uri to that endpoint with their own
// site as the target, and the code arrives in a URL that forwards it on (RFC
// 9700 section 4.1.2). RFC 9700 section 4.11.1: "Clients MUST NOT expose open
// redirectors. Attackers may use open redirectors to produce URLs pointing to
// the client and utilize them to exfiltrate authorization codes and access
// tokens". Resolve the target against your own origin, then compare origins:
//
//	new URL("//attacker.invalid/", "https://shop.example.com").origin  // "https://attacker.invalid"
//
// TODO:
//  1. Answer 400 when the target's origin is not the shop's own origin.
export const origin = "https://shop.example.com";

// GET /go?to=/cart&utm_source=mail redirects to /cart?utm_source=mail: the
// marketing team wants every other parameter passed through.
export async function go(request: Request): Promise<Response> {
	const params = new URL(request.url).searchParams;
	const to = params.get("to");
	if (to === null || !URL.canParse(to, origin)) return new Response("bad target", { status: 400 });
	const target = new URL(to, origin);
	if (target.origin !== origin) return new Response("bad target", { status: 400 });
	params.delete("to");
	for (const [name, value] of params) target.searchParams.append(name, value);
	return new Response(null, { status: 302, headers: { location: target.href } });
}
