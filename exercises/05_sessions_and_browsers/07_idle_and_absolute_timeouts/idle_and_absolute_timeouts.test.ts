import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createSessionStore, type Limits } from "./idle_and_absolute_timeouts.ts";

export const shipped_failure = "must end at the absolute timeout";

const minute = 60_000;
const hour = 60 * minute;

// NIST SP 800-63B-4 sections 2.2.3 and 2.3.3.
const aal2: Limits = { idleMs: hour, absoluteMs: 24 * hour };
const aal3: Limits = { idleMs: 15 * minute, absoluteMs: 12 * hour };

test("a session that nobody uses ends at the inactivity timeout", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createSessionStore(clock.now, aal2);
	const id = store.create("alice");
	clock.advance(aal2.idleMs - 1);
	assert.equal(
		store.get(id),
		"alice",
		"a session a millisecond short of the inactivity timeout is still valid (NIST SP 800-63B-4 section 2.2.3)",
	);
	clock.advance(aal2.idleMs);
	assert.equal(store.get(id), undefined, "a session idle for the full inactivity timeout must end (NIST SP 800-63B-4 section 2.2.3)");
});

test("activity keeps a session alive only until the overall timeout", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createSessionStore(clock.now, aal2);
	const id = store.create("alice");
	for (let step = 1; step < 48; step++) {
		clock.advance(30 * minute);
		assert.equal(store.get(id), "alice", `an active session is valid after ${step * 30} minutes`);
	}
	clock.advance(30 * minute);
	assert.equal(
		store.get(id),
		undefined,
		"a session must end at the absolute timeout of 24 hours even when it is in constant use (NIST SP 800-63B-4 section 2.2.3)",
	);
});

test("the AAL3 limits are shorter: 15 minutes idle and 12 hours overall", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createSessionStore(clock.now, aal3);
	const id = store.create("alice");
	for (let step = 1; step < 72; step++) {
		clock.advance(10 * minute);
		assert.equal(store.get(id), "alice", `an active AAL3 session is valid after ${step * 10} minutes`);
	}
	clock.advance(10 * minute);
	assert.equal(store.get(id), undefined, "an AAL3 session must end at 12 hours (NIST SP 800-63B-4 section 2.3.3)");
});
