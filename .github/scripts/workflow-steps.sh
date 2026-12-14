#!/usr/bin/env bash
# Parse workflow commands, job conditions and dispatch inputs with Bun.
workflow_steps_run() {
	local script="${BASH_SOURCE[0]%/*}/workflow-steps.ts"

	if command -v bun >/dev/null 2>&1; then
		bun "${script}" "$@"
	elif command -v mise >/dev/null 2>&1; then
		mise exec -- bun "${script}" "$@"
	else
		printf 'workflow-steps.sh: bun is not on PATH, so the workflow parser cannot run.\n' >&2
		printf '                   Install it (see .github/actions/setup-bun) rather than skipping these checks.\n' >&2
		return 127
	fi
}

# The first of the given script paths that some step in the workflow executes.
# Prints nothing when no step runs any of them; returns non-zero when the file
# cannot be parsed.
workflow_runs_script() {
	workflow_steps_run runs-script "$@"
}

# The run lines from one job, after YAML folding and alias resolution. This
# reads shell text, including comments; callers must check command positions.
# A missing job or malformed run value returns non-zero, not an empty answer.
workflow_run_lines() {
	workflow_steps_run run-lines "$@"
}

# One scalar key of one job, as the parser read it — `if:`, say. Quoting and
# line folding are the parser's problem rather than the caller's, which is the
# point: `if: >-` over three lines is one expression to GitHub and has to be
# one string here.
workflow_job_field() {
	workflow_steps_run job-field "$@"
}

# One scalar key of one `workflow_dispatch` input, read from that input's own
# mapping and nowhere else. Returns non-zero when the input does not declare
# the key, because "no default" and "defaults to the empty string" are
# different facts about a dispatch form and a caller asserting a default's
# value must not read the first as the second.
workflow_input_field() {
	workflow_steps_run input-field "$@"
}

# The keys one `workflow_dispatch` input declares, one per line. This is the
# query for whether a key is there at all — an assertion that an input must
# have NO default is about the key's presence, not its value.
workflow_input_fields() {
	workflow_steps_run input-fields "$@"
}
