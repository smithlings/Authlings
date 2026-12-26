// A node:test reporter that writes one JSON line per failing test, in the
// order node reports them. check.ts loads it next to the spec reporter, so
// verify shipped can read the first failure without parsing spec output.
import type { TestEvent } from "node:test/reporters";

export interface Failure {
	name: string;
	message: string;
}

/** The message the test threw. node wraps it in ERR_TEST_FAILURE and keeps the original as the cause. */
function messageOf(error: Error): string {
	const cause: unknown = error.cause;
	return Error.isError(cause) ? cause.message : error.message;
}

export default async function* failures(source: AsyncIterable<TestEvent>): AsyncGenerator<string> {
	for await (const event of source) {
		if (event.type !== "test:fail" || event.data.details.type === "suite") continue;
		const failure: Failure = { name: event.data.name, message: messageOf(event.data.details.error) };
		yield `${JSON.stringify(failure)}\n`;
	}
}
