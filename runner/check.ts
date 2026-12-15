import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { promisify, stripVTControlCharacters } from "node:util";
import type { Failure } from "./failures.ts";

const run = promisify(execFile);

export const ROOT = join(import.meta.dirname, "..");
export const MARKER = "// I AM NOT DONE";

const TSC = join(ROOT, "node_modules", ".bin", "tsc");
const CACHE = join(ROOT, "node_modules", ".cache", "authlings");
const REPORTER = join(import.meta.dirname, "failures.ts");

/** A problem with the setup rather than with an exercise. main.ts exits with 3 for it. */
export class RunnerError extends Error {}

export type Tree = "exercises" | "solutions";

export interface FirstFailure {
	/** "tsc", or the title of the failing test. */
	where: string;
	/** What verify shipped matches shipped_failure against. */
	message: string;
}

export interface Result {
	dir: string;
	/** Which step failed, or undefined when the type-check and the tests passed. */
	failed: "types" | "tests" | undefined;
	/** The first tsc error line, or the first failing test and its message. undefined when nothing failed. */
	firstFailure: FirstFailure | undefined;
	/** The marker is still in one of the exercise's files. */
	pending: boolean;
	output: string;
}

export const isDone = (r: Result): boolean => r.failed === undefined && !r.pending;

/** The exercise's name relative to its tree, such as 07_jose/05_refuse_alg_none. */
export const nameOf = (base: string, dir: string): string => relative(base, dir).split(sep).slice(1).join("/");

/**
 * Every directory under base/tree that holds a *.test.ts file, in order. A
 * missing tree has no exercises. With a chapter, only exercises whose name
 * starts with it: "07" and "07_jose" both pick 07_jose.
 */
export async function exercises(base: string, tree: Tree, chapter?: string): Promise<string[]> {
	if (!existsSync(join(base, tree))) return [];
	const entries = await readdir(join(base, tree), { recursive: true, withFileTypes: true });
	const dirs = new Set<string>();
	for (const e of entries) {
		if (e.isFile() && e.name.endsWith(".test.ts")) dirs.add(e.parentPath);
	}
	const all = [...dirs].sort();
	return chapter === undefined ? all : all.filter((d) => nameOf(base, d).startsWith(chapter));
}

async function sources(dir: string): Promise<string[]> {
	const names = await readdir(dir);
	return names.filter((n) => n.endsWith(".ts")).sort();
}

export function requireToolchain(): void {
	if (!existsSync(TSC)) throw new RunnerError(`TypeScript is not installed at ${relative(ROOT, TSC)}. Run npm install first.`);
}

const cacheKey = (dir: string): string => relative(ROOT, dir).replaceAll(sep, "__").replaceAll("..", "up");

async function typecheck(dir: string, colour: boolean): Promise<string | undefined> {
	await mkdir(CACHE, { recursive: true });
	const config = join(CACHE, `${cacheKey(dir)}.json`);
	await writeFile(config, JSON.stringify({ extends: join(ROOT, "tsconfig.json"), include: [join(dir, "**", "*.ts")] }));
	try {
		await run(TSC, ["-p", config, "--pretty", String(colour)], { cwd: ROOT });
		return undefined;
	} catch (err) {
		return outputOf(err);
	}
}

/** The environment for a nested node --test. */
function testEnv(colour: boolean): NodeJS.ProcessEnv {
	// When the runner itself runs under node --test (its end-to-end test), it
	// inherits NODE_TEST_CONTEXT. A nested run that keeps it reports to the
	// outer runner instead of printing and exiting non-zero, so drop it.
	const { NODE_TEST_CONTEXT: _, FORCE_COLOR: __, ...env } = process.env;
	return colour ? { ...env, FORCE_COLOR: "1" } : env;
}

async function test(dir: string, files: string[], colour: boolean): Promise<{ output: string; first: FirstFailure } | undefined> {
	const tests = files.filter((f) => f.endsWith(".test.ts"));
	const log = join(CACHE, `${cacheKey(dir)}.failures.jsonl`);
	await rm(log, { force: true });
	const args = ["--test", "--test-reporter=spec", "--test-reporter-destination=stdout"];
	args.push(`--test-reporter=${REPORTER}`, `--test-reporter-destination=${log}`, ...tests);
	try {
		await run(process.execPath, args, { cwd: dir, env: testEnv(colour) });
		return undefined;
	} catch (err) {
		const output = outputOf(err);
		const lines = existsSync(log) ? (await readFile(log, "utf8")).split("\n").filter((l) => l !== "") : [];
		const first = lines[0] === undefined ? undefined : (JSON.parse(lines[0]) as Failure);
		return {
			output,
			first:
				first === undefined
					? { where: "node --test", message: "no failing test was reported" }
					: { where: first.name, message: first.message.trim() },
		};
	}
}

function outputOf(err: unknown): string {
	if (err !== null && typeof err === "object" && "stdout" in err && "stderr" in err) {
		return `${String(err.stdout)}${String(err.stderr)}`.trim();
	}
	throw err;
}

function firstTypeError(output: string): FirstFailure {
	const line = stripVTControlCharacters(output)
		.split("\n")
		.find((l) => /error TS\d+/.test(l));
	return { where: "tsc", message: line ?? "tsc failed without an error line" };
}

export async function check(dir: string, colour = false): Promise<Result> {
	const files = await sources(dir);
	const texts = await Promise.all(files.map((f) => readFile(join(dir, f), "utf8")));
	const pending = texts.some((t) => t.includes(MARKER));

	const typeErrors = await typecheck(dir, colour);
	if (typeErrors !== undefined) return { dir, failed: "types", firstFailure: firstTypeError(typeErrors), pending, output: typeErrors };
	const testErrors = await test(dir, files, colour);
	if (testErrors !== undefined) return { dir, failed: "tests", firstFailure: testErrors.first, pending, output: testErrors.output };
	return { dir, failed: undefined, firstFailure: undefined, pending, output: "" };
}

/** Checks every directory, a few at a time, and returns the results in order. */
export async function checkAll(dirs: string[], colour = false, limit = 4): Promise<Result[]> {
	const results: Result[] = new Array(dirs.length);
	let next = 0;
	const worker = async (): Promise<void> => {
		while (next < dirs.length) {
			const i = next++;
			results[i] = await check(dirs[i]!, colour);
		}
	};
	await Promise.all(Array.from({ length: limit }, worker));
	return results;
}

export type Declaration = { ok: true; value: string } | { ok: false; problem: string };

const DECLARATION = /^export const shipped_failure = (.*);\s*$/gm;

/**
 * Reads `export const shipped_failure = "...";` from the exercise's test
 * files. The value is a one-line double-quoted string with JSON escapes, so
 * it can be read without running the file.
 */
export async function declaredFailure(dir: string): Promise<Declaration> {
	const tests = (await sources(dir)).filter((f) => f.endsWith(".test.ts"));
	const found: string[] = [];
	for (const f of tests) {
		for (const m of (await readFile(join(dir, f), "utf8")).matchAll(DECLARATION)) found.push(m[1]!);
	}
	if (found.length === 0) {
		return { ok: false, problem: 'its test file has no line `export const shipped_failure = "...";`' };
	}
	if (found.length > 1) return { ok: false, problem: `its test files declare shipped_failure ${found.length} times` };
	const literal = found[0]!;
	let value: unknown;
	try {
		value = literal.startsWith('"') ? JSON.parse(literal) : undefined;
	} catch {
		value = undefined;
	}
	if (typeof value !== "string") return { ok: false, problem: `shipped_failure must be a one-line double-quoted string, not ${literal}` };
	if (value.trim() === "") return { ok: false, problem: "shipped_failure is empty, so it would match any failure" };
	return { ok: true, value };
}

/** Test files that are missing from the solution or differ from it. The two trees must test the same thing. */
export async function testDrift(exerciseDir: string, solutionDir: string): Promise<string[]> {
	if (!existsSync(solutionDir)) return ["the solution directory is missing"];
	const tests = (await sources(exerciseDir)).filter((f) => f.endsWith(".test.ts"));
	const theirs = new Set((await sources(solutionDir)).filter((f) => f.endsWith(".test.ts")));
	const drift: string[] = [];
	for (const f of tests) {
		if (!theirs.has(f)) drift.push(`${f} is missing from the solution`);
		else if ((await readFile(join(exerciseDir, f), "utf8")) !== (await readFile(join(solutionDir, f), "utf8"))) {
			drift.push(`${f} differs from the solution's copy`);
		}
		theirs.delete(f);
	}
	for (const f of theirs) drift.push(`${f} is only in the solution`);
	return drift;
}
