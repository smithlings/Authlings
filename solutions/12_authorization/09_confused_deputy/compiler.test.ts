import assert from "node:assert/strict";
import { test } from "node:test";
import { compile, FileSystem, type Principal } from "./compiler.ts";

export const shipped_failure = "the billing file must survive";

const alice: Principal = { name: "alice", home: "users/alice" };
const program = "      PROGRAM HELLO\n      PRINT *, 'HELLO'\n      END\n";

function system(): FileSystem {
	return new FileSystem({ "sysx/bill": "alice 12.40\nbob 3.10\n", "sysx/stat": "" });
}

test("the compiler records its statistics with its own licence", () => {
	const files = system();
	compile(files, alice, program, "users/alice/hello.dbg");
	assert.equal(files.read("sysx/stat"), "alice 3\n");
});

test("the compiler writes debug output where the caller may write", () => {
	const files = system();
	compile(files, alice, program, "users/alice/hello.dbg");
	assert.equal(files.read("users/alice/hello.dbg"), "compiled 3 statements\n");
});

test("a caller cannot point the debug output at the billing file", () => {
	const files = system();
	let refused = false;
	try {
		compile(files, alice, program, "sysx/bill");
	} catch {
		refused = true;
	}
	assert.equal(
		files.read("sysx/bill"),
		"alice 12.40\nbob 3.10\n",
		"the billing file must survive: the caller's name for a file is used with the caller's authority (Hardy 1988)",
	);
	assert.equal(refused, true, "alice may not write in sysx, so the compile is refused");
});
