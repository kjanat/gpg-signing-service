/** Read workflow commands, job conditions and dispatch inputs for the shell tests. */

import { readFileSync } from 'node:fs';
import { parseDocument } from 'yaml';

/** Interpreters that run the script named as their first argument. */
const INTERPRETERS = new Set(['bash', 'sh', 'python', 'python3']);

/** `NAME=value` prefixes a command rather than being one. */
const ENV_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

interface Step {
	run?: unknown;
}

interface Job {
	steps?: unknown;
	[key: string]: unknown;
}

class Unparseable extends Error {}

function fail(message: string): never {
	throw new Unparseable(message);
}

/** Reject partial documents returned by YAML error recovery. */
function readDocument(file: string): Record<string, unknown> {
	let source: string;
	try {
		source = readFileSync(file, 'utf8');
	} catch (error) {
		fail(`cannot read ${file}: ${error instanceof Error ? error.message : String(error)}`);
	}

	const doc = parseDocument(source, { prettyErrors: false });
	if (doc.errors.length > 0) {
		fail(`${file} is not parseable YAML: ${doc.errors.map((e) => e.message).join('; ')}`);
	}

	const root: unknown = doc.toJS({ maxAliasCount: 100 });
	if (root === null || typeof root !== 'object' || Array.isArray(root)) {
		fail(`${file} is not a workflow: its top level is not a mapping`);
	}

	return root as Record<string, unknown>;
}

function readJobs(file: string): Record<string, Job> {
	const jobs: unknown = readDocument(file).jobs;
	if (jobs === null || jobs === undefined || typeof jobs !== 'object' || Array.isArray(jobs)) {
		fail(`${file} has no jobs: mapping`);
	}

	return jobs as Record<string, Job>;
}

/** The jobs a query covers: one named job, or all of them. */
function selectJobs(file: string, jobs: Record<string, Job>, jobId: string | null): [string, Job][] {
	if (jobId === null) return Object.entries(jobs);

	const job = jobs[jobId];
	if (job === undefined) {
		fail(`${file} has no job named ${jobId} (jobs: ${Object.keys(jobs).join(', ') || 'none'})`);
	}
	return [[jobId, job]];
}

function stepsOf(file: string, jobId: string, job: Job): Step[] {
	if (job === null || typeof job !== 'object') fail(`${file}: job ${jobId} is not a mapping`);

	const steps: unknown = job.steps;
	if (steps === undefined) return [];
	if (!Array.isArray(steps)) fail(`${file}: job ${jobId} has a steps: that is not a sequence`);

	return steps.map((step, index) => {
		if (step === null || typeof step !== 'object' || Array.isArray(step)) {
			fail(`${file}: job ${jobId} step ${index + 1} is not a mapping`);
		}
		return step as Step;
	});
}

/**
 * The shell commands one `run:` scalar executes, one per element.
 *
 * The parser has already applied the block style, which is the whole reason
 * this is a parse: a literal block (`|`) keeps its newlines and is several
 * commands, a folded block (`>`) joins its lines into one, and an inline scalar
 * is one. Splitting the RESULT on newlines therefore matches what the runner's
 * shell sees, for every style, including the indentation and chomping
 * indicators (`>-`, `|2+`) that change where those newlines land.
 */
function commandsOf(script: string): string[] {
	return script.split('\n');
}

/**
 * Does one shell command line run this script?
 *
 * The command word decides: the path itself runs it, so does an interpreter
 * given it as a first argument, and so does either behind `NAME=value`
 * assignments. Everything else that names it — `echo <path>`, `cat <path>`, a
 * `#` comment, a folded continuation that made it an argument — does not.
 *
 * Deliberately narrow. Splitting on whitespace is not shell word splitting, so
 * a quoted or substituted spelling reads as "not wired" — which fails the
 * suite rather than passing it, and that is the direction an error here has to
 * go.
 */
function commandExecutes(command: string, script: string): boolean {
	const words = command
		.trim()
		.split(/\s+/)
		.filter((word) => word.length > 0);

	let index = 0;
	while (index < words.length && ENV_ASSIGNMENT.test(words[index] as string)) index += 1;

	let word = words[index];
	if (word === undefined || word.startsWith('#')) return false;
	if (INTERPRETERS.has(word)) word = words[index + 1];
	if (word === undefined) return false;

	return word.replace(/^\.\//, '') === script.replace(/^\.\//, '');
}

/** The parsed run lines in one job, or all jobs when no job is selected. */
function runLines(file: string, only: string | null): string[] {
	const jobs = readJobs(file);
	const lines: string[] = [];

	for (const [jobId, job] of selectJobs(file, jobs, only)) {
		for (const step of stepsOf(file, jobId, job)) {
			if (step.run === undefined) continue;
			if (typeof step.run !== 'string') fail(`${file}: job ${jobId} has a run: that is not a string`);

			lines.push(...commandsOf(step.run));
		}
	}

	return lines;
}

/** The first of `scripts` that some step in `file` — or in one job — executes, or "". */
function runsScript(file: string, only: string | null, scripts: string[]): string {
	for (const command of runLines(file, only)) {
		for (const script of scripts) {
			if (commandExecutes(command, script)) return script;
		}
	}

	return '';
}

/** One scalar field of one job — `if:`, say — as written after parsing. */
function jobField(file: string, jobId: string, field: string): string {
	const jobs = readJobs(file);
	const [[, job]] = selectJobs(file, jobs, jobId) as [[string, Job]];

	const value: unknown = job[field];
	if (value === undefined) fail(`${file}: job ${jobId} has no ${field}:`);
	if (typeof value === 'string') return value;
	if (typeof value === 'number' || typeof value === 'boolean') return String(value);

	return fail(`${file}: job ${jobId} has a ${field}: that is not a scalar`);
}

/**
 * The mapping one `workflow_dispatch` input declares, and nothing outside it.
 *
 * This is the whole point of the query. A dispatch input's `default:` is what
 * an operator gets for leaving the box alone, and reading it by scanning
 * forward from the input's name finds the next input's default when this one
 * has none — which is the difference between "dry_run defaults to true" and
 * "nothing sets dry_run, and the value being reported belongs to another
 * input". The mapping bounds itself.
 *
 * `on:` is the key GitHub reads. Under the YAML 1.1 schema it is also a
 * spelling of the boolean `true`, so both are looked for rather than assuming
 * which schema parsed the file.
 */
function inputMapping(file: string, name: string): Record<string, unknown> {
	const root = readDocument(file);
	const on: unknown = root.on ?? root.true;
	if (on === null || on === undefined || typeof on !== 'object' || Array.isArray(on)) {
		fail(`${file} has no on: mapping`);
	}

	const dispatch: unknown = (on as Record<string, unknown>).workflow_dispatch;
	if (dispatch === null || dispatch === undefined || typeof dispatch !== 'object' || Array.isArray(dispatch)) {
		fail(`${file} has no on.workflow_dispatch: mapping`);
	}

	const inputs: unknown = (dispatch as Record<string, unknown>).inputs;
	if (inputs === null || inputs === undefined || typeof inputs !== 'object' || Array.isArray(inputs)) {
		fail(`${file} has no on.workflow_dispatch.inputs: mapping`);
	}

	const input: unknown = (inputs as Record<string, unknown>)[name];
	if (input === undefined) {
		fail(`${file} has no ${name} input (inputs: ${Object.keys(inputs).join(', ') || 'none'})`);
	}
	if (input === null || typeof input !== 'object' || Array.isArray(input)) {
		fail(`${file}: input ${name} is not a mapping`);
	}

	return input as Record<string, unknown>;
}

/**
 * One scalar key of one dispatch input.
 *
 * An absent key is a failure rather than an empty line: "this input declares
 * no default" and "this input defaults to the empty string" are different
 * facts, and a caller asserting the value of a default must not read the first
 * as the second. `input-fields` is the query for whether a key is there at all.
 */
function inputField(file: string, name: string, field: string): string {
	const input = inputMapping(file, name);

	if (!(field in input)) fail(`${file}: input ${name} has no ${field}: of its own`);

	const value: unknown = input[field];
	if (typeof value === 'string') return value;
	if (typeof value === 'number' || typeof value === 'boolean') return String(value);

	return fail(`${file}: input ${name} has a ${field}: that is not a scalar`);
}

/** The keys one dispatch input declares, one per line. */
function inputFields(file: string, name: string): string[] {
	return Object.keys(inputMapping(file, name));
}

function main(argv: string[]): number {
	const [command, file, ...rest] = argv;
	if (command === undefined || file === undefined) {
		process.stderr.write(
			'usage: workflow-steps.ts <runs-script|run-lines|job-field|input-field|input-fields> <file> ...\n',
		);
		return 2;
	}

	try {
		switch (command) {
			case 'runs-script': {
				let jobId: string | null = null;
				const scripts: string[] = [];
				for (let index = 0; index < rest.length; index += 1) {
					if (rest[index] === '--job') {
						jobId = rest[index + 1] ?? fail('--job needs a job id');
						index += 1;
					} else {
						scripts.push(rest[index] as string);
					}
				}
				if (scripts.length === 0) fail('runs-script needs at least one script path');
				const found = runsScript(file, jobId, scripts);
				if (found !== '') process.stdout.write(`${found}\n`);
				return 0;
			}
			case 'run-lines': {
				const [jobId] = rest;
				if (jobId === undefined) fail('run-lines needs a job id');
				for (const line of runLines(file, jobId)) process.stdout.write(`${line}\n`);
				return 0;
			}
			case 'job-field': {
				const [jobId, field] = rest;
				if (jobId === undefined || field === undefined) fail('job-field needs a job id and a field');
				process.stdout.write(`${jobField(file, jobId, field)}\n`);
				return 0;
			}
			case 'input-field': {
				const [name, field] = rest;
				if (name === undefined || field === undefined) fail('input-field needs an input name and a field');
				process.stdout.write(`${inputField(file, name, field)}\n`);
				return 0;
			}
			case 'input-fields': {
				const [name] = rest;
				if (name === undefined) fail('input-fields needs an input name');
				for (const key of inputFields(file, name)) process.stdout.write(`${key}\n`);
				return 0;
			}
			default:
				process.stderr.write(`workflow-steps.ts: unknown command ${command}\n`);
				return 2;
		}
	} catch (error) {
		if (error instanceof Unparseable) {
			process.stderr.write(`workflow-steps.ts: ${error.message}\n`);
			return 1;
		}
		throw error;
	}
}

process.exit(main(process.argv.slice(2)));
