import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { type Employee, type PayrollRecord, payrollHandler } from "./payroll.ts";

export const shipped_failure = "the hour comes from the server clock";

const sessions = new Map<string, Employee>([
	["tok-hana", { id: "e-hana", department: "hr" }],
	["tok-erik", { id: "e-erik", department: "engineering" }],
]);
const payroll = new Map<string, PayrollRecord>([
	["e-erik", { employeeId: "e-erik", department: "engineering", salaryCents: 9_100_000 }],
	["e-cleo", { employeeId: "e-cleo", department: "executive", salaryCents: 40_000_000 }],
]);

const tenAm = Date.UTC(2026, 11, 14, 10, 0, 0);
const threeAm = Date.UTC(2026, 11, 14, 3, 0, 0);

function get(at: number, token: string, id: string, headers: Record<string, string> = {}): Promise<Response> {
	const clock = createClock(at);
	const handler = payrollHandler({ sessions, payroll }, clock.now);
	return handler(new Request(`https://hr.example.com/payroll/${id}`, { headers: { authorization: `Bearer ${token}`, ...headers } }));
}

test("HR reads an engineer's payroll record at 10:00", async () => {
	assert.equal((await get(tenAm, "tok-hana", "e-erik")).status, 200);
});

test("an engineer cannot read payroll", async () => {
	assert.equal((await get(tenAm, "tok-erik", "e-erik")).status, 403, "the subject attribute department must be hr");
});

test("HR cannot read executive records", async () => {
	assert.equal((await get(tenAm, "tok-hana", "e-cleo")).status, 403, "the object attribute department excludes executive");
});

test("HR cannot read payroll at 03:00", async () => {
	assert.equal((await get(threeAm, "tok-hana", "e-erik")).status, 403, "03:00 UTC is outside business hours");
});

test("a forged Date header does not move the hour", async () => {
	const forged = { date: new Date(tenAm).toUTCString() };
	const response = await get(threeAm, "tok-hana", "e-erik", forged);
	assert.equal(
		response.status,
		403,
		"the hour comes from the server clock, not the client's Date header: environment conditions must be tamper proof (NIST SP 800-162 section 3.1.3.5)",
	);
});
