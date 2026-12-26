// I AM NOT DONE

// Attribute-based access control decides on attributes of the subject, the
// object and the environment. Each must come from a source the client cannot
// write: a rule "HR reads payroll only in business hours" that reads the hour
// from the request's Date header lets a caller at 03:00 claim it is 10:00.
// NIST SP 800-162 section 3.1.3.5: environment condition values must be
// "globally accessible, tamper proof, and relevant for the environments
// where they are used."
//
//	const weekday = new Date(now()).getUTCDay();
//
// TODO:
//  1. Take the hour from now(), never from the request.

export interface Employee {
	readonly id: string;
	readonly department: string;
}

export interface PayrollRecord {
	readonly employeeId: string;
	readonly department: string;
	readonly salaryCents: number;
}

export interface Directory {
	readonly sessions: ReadonlyMap<string, Employee>;
	readonly payroll: ReadonlyMap<string, PayrollRecord>;
}

const openHourUtc = 8;
const closeHourUtc = 18;

function allowed(subject: Employee, object: PayrollRecord, hourUtc: number): boolean {
	const businessHours = hourUtc >= openHourUtc && hourUtc < closeHourUtc;
	return subject.department === "hr" && object.department !== "executive" && businessHours;
}

export function payrollHandler(directory: Directory, now: () => number): (request: Request) => Promise<Response> {
	return async (request) => {
		const token = request.headers.get("authorization")?.replace(/^Bearer /, "") ?? "";
		const subject = directory.sessions.get(token);
		if (subject === undefined) {
			return new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer realm="payroll"' } });
		}
		const id = new URL(request.url).pathname.split("/").at(-1) ?? "";
		const object = directory.payroll.get(id);
		if (object === undefined) {
			return new Response(null, { status: 404 });
		}
		const hourUtc = new Date(request.headers.get("date") ?? now()).getUTCHours();
		return allowed(subject, object, hourUtc) ? Response.json(object) : new Response(null, { status: 403 });
	};
}
