import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const MAIN = join(import.meta.dirname, "main.ts");
const FIXTURES = join(import.meta.dirname, "test-fixtures");

interface Run {
	code: number;
	stdout: string;
	stderr: string;
}

/** Runs the runner as a learner would, with no terminal attached, and collects all three outputs. */
function runner(...args: string[]): Promise<Run> {
	const { NODE_TEST_CONTEXT: _, FORCE_COLOR: __, ...env } = process.env;
	return new Promise((resolve) => {
		execFile(process.execPath, [MAIN, ...args], { env }, (err, stdout, stderr) => {
			const code = err === null ? 0 : typeof err.code === "number" ? err.code : -1;
			resolve({ code, stdout, stderr });
		});
	});
}

const root = (name: string): string[] => ["--root", join(FIXTURES, name)];

test("a shipped exercise that fails with its declared message passes verify shipped", async () => {
	const r = await runner(...root("declared"), "verify", "shipped");
	assert.deepEqual(r, {
		code: 0,
		stdout:
			'ok   00_fixture/01_expiry fails on tests with "refused at the instant exp names"\nAll 1 fail as shipped, each for its declared reason.\n',
		stderr: "",
	});
});

test("a solution that passes and has no marker passes verify solutions", async () => {
	const r = await runner(...root("declared"), "verify", "solutions");
	assert.deepEqual(r, { code: 0, stdout: "All 1 in solutions/ pass.\n", stderr: "" });
});

test("a type error is matched against the first tsc error line", async () => {
	const r = await runner(...root("type_error"), "verify", "shipped");
	assert.equal(r.code, 0, r.stdout);
	assert.match(r.stdout, /^ok {3}00_fixture\/01_expiry fails on types with "TS2322"\n/);
	assert.equal(r.stderr, "");
});

test("an exercise that fails for another reason is reported with both messages and exits 1", async () => {
	const r = await runner(...root("wrong_reason"), "verify", "shipped");
	assert.equal(r.code, 1);
	assert.equal(
		r.stdout,
		[
			"bug  00_fixture/01_expiry: fails for another reason than the one its test declares",
			'       declared: "refused at the instant exp names"',
			'       first failure (a token is refused at the instant its exp names): "exp is not a NumericDate"',
			"1 of 1 exercises are broken as shipped.",
			"",
		].join("\n"),
	);
	assert.equal(r.stderr, "");
});

test("an exercise whose test file declares no shipped_failure is a bug", async () => {
	const r = await runner(...root("undeclared"), "verify", "shipped");
	assert.equal(r.code, 1);
	assert.equal(
		r.stdout,
		'bug  00_fixture/01_expiry: its test file has no line `export const shipped_failure = "...";`\n1 of 1 exercises are broken as shipped.\n',
	);
});

test("an exercise that passes as shipped is a bug", async () => {
	const r = await runner(...root("passes_as_shipped"), "verify", "shipped");
	assert.equal(r.code, 1);
	assert.equal(r.stdout, "bug  00_fixture/01_expiry: passes as shipped\n1 of 1 exercises are broken as shipped.\n");
});

test("a test file that differs between the two trees is a bug", async () => {
	const r = await runner(...root("drift"), "verify", "shipped");
	assert.equal(r.code, 1);
	assert.equal(
		r.stdout,
		"bug  00_fixture/01_expiry: expiry.test.ts differs from the solution's copy\n1 of 1 exercises are broken as shipped.\n",
	);
});

test("verify on an unfinished exercise prints the failing test and exits 1", async () => {
	const r = await runner(...root("declared"), "verify");
	assert.equal(r.code, 1);
	assert.match(r.stdout, /^fail 00_fixture\/01_expiry type-checks, but a test failed:\n/);
	assert.match(r.stdout, /a token is refused at the instant exp names \(RFC 7519 section 4\.1\.4\)/);
	assert.match(r.stdout, /1 of 1 in exercises\/ are not done\.\n$/);
	assert.equal(r.stdout.includes("\u001b["), false, "no colour codes without a terminal");
});

test("run checks one exercise by name", async () => {
	const r = await runner(...root("declared"), "run", "00_fixture/01_expiry");
	assert.equal(r.code, 1);
	assert.match(r.stdout, /^fail 00_fixture\/01_expiry type-checks, but a test failed:/);
});

test("list shows todo for an unfinished exercise and exits 0", async () => {
	const r = await runner(...root("declared"), "list");
	assert.deepEqual(r, { code: 0, stdout: "todo  00_fixture/01_expiry\n\n0/1 done\n", stderr: "" });
});

test("a chapter prefix picks matching chapters, and one that matches nothing is a usage error", async () => {
	const hit = await runner(...root("declared"), "verify", "shipped", "00");
	assert.equal(hit.code, 0);
	const miss = await runner(...root("declared"), "verify", "shipped", "07_jose");
	assert.equal(miss.code, 2);
	assert.equal(miss.stdout, "");
	assert.match(miss.stderr, /^authlings: no chapter in exercises\/ starts with "07_jose"\n/);
});

test("an empty tree has no exercises, and every verify exits 0", async () => {
	const empty = await mkdtemp(join(tmpdir(), "authlings-empty-"));
	try {
		for (const args of [["verify"], ["verify", "solutions"], ["verify", "shipped"]]) {
			const r = await runner("--root", empty, ...args);
			const tree = args[1] === "solutions" ? "solutions" : "exercises";
			assert.deepEqual(r, { code: 0, stdout: `No exercises in ${tree}/.\n`, stderr: "" }, args.join(" "));
		}
	} finally {
		await rm(empty, { recursive: true });
	}
});

test("--help and the bare command print usage to stdout and exit 0", async () => {
	for (const args of [["--help"], ["-h"], []]) {
		const r = await runner(...args);
		assert.equal(r.code, 0, args.join(" "));
		assert.match(r.stdout, /^usage: npm run <command>/);
		assert.match(r.stdout, /npm run verify -- shipped 07_jose/);
		assert.equal(r.stderr, "");
	}
});

test("usage errors go to stderr with the usage and exit 2", async () => {
	const cases: [string[], RegExp][] = [
		[["frobnicate"], /unknown command frobnicate/],
		[["verify", "shipped", "07", "extra"], /too many arguments for verify/],
		[["run"], /run needs an exercise name/],
		[["run", "99_nothing/01_here"], /no exercise named 99_nothing\/01_here/],
		[["--root", join(FIXTURES, "missing"), "list"], /is not a directory/],
		[["--colour", "list"], /Unknown option '--colour'/],
	];
	for (const [args, message] of cases) {
		const r = await runner(...args);
		assert.equal(r.code, 2, args.join(" "));
		assert.equal(r.stdout, "", args.join(" "));
		assert.match(r.stderr, message);
		assert.match(r.stderr, /usage: npm run <command>/);
	}
});
