#!/usr/bin/env bash
# Exercise workflow commands, job conditions and dispatch inputs.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"

# shellcheck source=.github/scripts/workflow-steps.sh
source "${repo_root}/.github/scripts/workflow-steps.sh"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT

workflow="${tmp_dir}/workflow.yml"
script='.github/scripts/sign-commits.sh'

# fixture <yaml>
fixture() { printf '%s\n' "$1" >"${workflow}"; }

# --- which script a step runs --------------------------------------------------

# runs_case <description> <expected> <yaml>
runs_case() {
	local description="$1" expected="$2" got status=0
	fixture "$3"
	got="$(workflow_runs_script "${workflow}" "${script}")" || status=$?
	if ((status != 0)); then
		printf 'FAIL: the wiring matcher failed to parse %s (exit %d)\n' "${description}" "${status}" >&2
		exit 1
	fi
	if [[ "${got}" != "${expected}" ]]; then
		printf 'FAIL: the wiring matcher read %s as %q, expected %q\n' \
			"${description}" "${got}" "${expected}" >&2
		exit 1
	fi
}

runs_case 'an inline step that runs the script' "${script}" \
	"jobs:
  sign:
    steps:
      - run: ${script}"

runs_case 'a step that runs it through an interpreter' "${script}" \
	"jobs:
  sign:
    steps:
      - run: bash ${script} --flag"

runs_case 'a step that runs it behind an environment assignment' "${script}" \
	"jobs:
  sign:
    steps:
      - run: GPG_SIGN_BIN=/tmp/x ${script}"

runs_case 'a literal block whose last line runs it' "${script}" \
	"jobs:
  sign:
    steps:
      - run: |
          export SOMETHING=1
          ${script}
      - run: git push"

runs_case 'a literal block with a chomping indicator' "${script}" \
	"jobs:
  sign:
    steps:
      - run: |-
          ${script}"

runs_case 'a step written as a flow mapping' "${script}" \
	"jobs:
  sign:
    steps: [{ run: ${script} }]"

runs_case 'a step whose run key is quoted' "${script}" \
	"jobs:
  sign:
    steps:
      - \"run\": ${script}"

# The bypass. YAML folds these two lines into `echo hello <path>`, one command,
# which prints the path rather than running it.
folded_argument="jobs:
  sign:
    steps:
      - run: >
          echo hello
          ${script}"

runs_case 'a folded block where the path is an argument to the line above' '' "${folded_argument}"

# ...and the same shape once a blank line ends the fold, where the path really
# is its own command. The two differ by one empty line and by nothing a line
# scanner can see.
runs_case 'a folded block where a blank line makes the path its own command' "${script}" \
	"jobs:
  sign:
    steps:
      - run: >
          echo hello

          ${script}"

runs_case 'a folded block that runs the script with its arguments folded in' "${script}" \
	"jobs:
  sign:
    steps:
      - run: >-
          ${script}
          --base main"

runs_case 'a comment quoting the run line it replaces' '' \
	"# - run: ${script}
jobs:
  sign:
    steps:
      - run: git push"

runs_case 'a step that only prints the path' '' \
	"jobs:
  sign:
    steps:
      - run: echo ${script}"

runs_case 'a shell comment inside a run block' '' \
	"jobs:
  sign:
    steps:
      - run: |
          # ${script} used to run here
          git push"

runs_case 'an env value naming the path' '' \
	"jobs:
  sign:
    steps:
      - env:
          SCRIPT: ${script}
        run: git push"

# The fixture is only worth asserting against if it defeats what it replaced.
# `grep -F` is what read these files before; it says "wired" for both of the
# cases the matcher above says '' for.
for bypass in "${folded_argument}" "jobs:
  sign:
    steps:
      - run: echo ${script}"; do
	if ! grep -Fq "${script}" <<<"${bypass}"; then
		printf 'FAIL: a negative fixture no longer even mentions %s, so it proves nothing\n' \
			"${script}" >&2
		exit 1
	fi
done

# --- failing closed ------------------------------------------------------------

# unparseable_case <description> <yaml>
unparseable_case() {
	local description="$1" got status=0
	fixture "$2"
	got="$(workflow_runs_script "${workflow}" "${script}" 2>/dev/null)" || status=$?
	if ((status == 0)); then
		printf 'FAIL: the wiring matcher accepted %s and answered %q; it has to fail closed\n' \
			"${description}" "${got}" >&2
		exit 1
	fi
}

unparseable_case 'malformed YAML' \
	'jobs:
  sign:
   - x
  bad: [1,'

unparseable_case 'a file with no jobs: at all' \
	'name: Sign
on: { workflow_dispatch: {} }'

unparseable_case 'a jobs: that is a sequence rather than a mapping' \
	'jobs:
  - sign'

unparseable_case 'a step that is not a mapping' \
	'jobs:
  sign:
    steps:
      - just a string'

unparseable_case 'a non-string run step' 'jobs:
  sign:
    steps:
      - run: [one, two]'
status=0
missing="$(workflow_runs_script "${tmp_dir}/not-here.yml" "${script}" 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: the wiring matcher answered %q for a file that does not exist\n' "${missing}" >&2
	exit 1
fi

# --- parsed command lines from one job -----------------------------------------

run_lines_case() {
	local description="$1" expected="$2" got
	fixture "$3"
	got="$(workflow_run_lines "${workflow}" client-test)" || exit 1
	if [[ "${got}" != "${expected}" ]]; then
		printf 'FAIL: run lines for %s were %q, expected %q\n' "${description}" "${got}" "${expected}" >&2
		exit 1
	fi
}

run_lines_case 'a flow job with an aliased step' 'task c:l' \
	'jobs:
  setup: { steps: [&Lint { run: task c:l }] }
  client-test: { steps: [*Lint] }'

run_lines_case 'literal shell commands' $'task c:t\ntask c:l' \
	'jobs:
  client-test:
    steps:
      - run: |-
          task c:t
          task c:l'

run_lines_case 'a folded argument, not a second command' 'echo task c:l' \
	'jobs:
  client-test:
    steps:
      - run: >-
          echo
          task c:l'

run_lines_case 'a command present only in another job' 'task c:t' \
	'jobs:
  lint: { steps: [{ run: task c:l }] }
  client-test: { steps: [{ run: task c:t }] }'

run_lines_case 'a job with no run steps' '' \
	'jobs: { client-test: { steps: [{ uses: $/.github/actions/setup-bun }] } }'

for invalid in \
	'jobs: { lint: { steps: [{ run: task c:l }] } }' \
	'jobs: { client-test: { steps: [{ run: [task, c:l] }] } }' \
	'jobs: { client-test: { steps: [not-a-mapping] } }' \
	'jobs: { client-test: ['; do
	fixture "${invalid}"
	if got="$(workflow_run_lines "${workflow}" client-test 2>/dev/null)"; then
		printf 'FAIL: run lines accepted a missing job or malformed workflow and answered %q\n' "${got}" >&2
		exit 1
	fi
done

# --- a job's own keys ----------------------------------------------------------

fixture "jobs:
  provenance:
    if: github.event_name == 'push' && github.event.deleted == false
    steps:
      - uses: actions/checkout@v7"
condition="$(workflow_job_field "${workflow}" provenance if)"
if [[ "${condition}" != "github.event_name == 'push' && github.event.deleted == false" ]]; then
	printf 'FAIL: job-field read the condition as %q\n' "${condition}" >&2
	exit 1
fi

# A folded condition is one expression to GitHub, so it has to be one string
# here. This is the shape a line-oriented `grep` of the `if:` line reads as
# half a condition.
fixture "jobs:
  provenance:
    if: >-
      github.event_name == 'push' &&
      github.event.deleted == false
    steps:
      - uses: actions/checkout@v7"
condition="$(workflow_job_field "${workflow}" provenance if)"
if [[ "${condition}" != "github.event_name == 'push' && github.event.deleted == false" ]]; then
	printf 'FAIL: job-field read a folded condition as %q\n' "${condition}" >&2
	exit 1
fi

status=0
got="$(workflow_job_field "${workflow}" provenance runs-on 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: job-field answered %q for a key the job does not have\n' "${got}" >&2
	exit 1
fi

# --- a dispatch input's own keys ----------------------------------------------

# Three inputs, and the middle one declares no default. This is the fixture the
# scan these queries replace gets wrong: from `push:` it walks forward past the
# end of that input and reports `build_from_source`'s default as `push`'s.
inputs_fixture="on:
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default: true
      push:
        type: boolean
        required: false
      build_from_source:
        type: boolean
        default: true
jobs:
  repair:
    steps:
      - uses: actions/checkout@v7"
fixture "${inputs_fixture}"

# The bypass, against the implementation it replaced: the scan does answer, and
# the answer belongs to another input.
inherited="$(awk '/^      push:/ { found = 1 } found && /default:/ { print $2; exit }' "${workflow}")"
if [[ "${inherited}" != "true" ]]; then
	printf 'FAIL: the fixture no longer reproduces the inheriting scan (it read %q)\n' "${inherited}" >&2
	exit 1
fi

# input_case <description> <input> <field> <expected>, "" meaning "not declared"
input_case() {
	local description="$1" input="$2" field="$3" expected="$4" got='' status=0
	got="$(workflow_input_field "${workflow}" "${input}" "${field}" 2>/dev/null)" || status=$?
	if [[ -z "${expected}" ]]; then
		if ((status == 0)); then
			printf 'FAIL: %s declares no %s, but input-field answered %q for %s\n' \
				"${input}" "${field}" "${got}" "${description}" >&2
			exit 1
		fi
		return 0
	fi
	if ((status != 0)); then
		printf 'FAIL: input-field could not read %s %s for %s (exit %d)\n' \
			"${input}" "${field}" "${description}" "${status}" >&2
		exit 1
	fi
	if [[ "${got}" != "${expected}" ]]; then
		printf 'FAIL: input-field read %s %s as %q for %s, expected %q\n' \
			"${input}" "${field}" "${got}" "${description}" "${expected}" >&2
		exit 1
	fi
}

input_case 'an input with no default of its own' push default ''
input_case 'the input above it' dry_run default true
input_case 'the input below it' build_from_source default true
input_case 'a key that is declared' push required false

# The absence of a key is a fact about the mapping, which is the query the
# "this bound must have no default" assertion is built on.
fields="$(workflow_input_fields "${workflow}" push)"
if [[ "${fields}" != "type
required" ]]; then
	printf 'FAIL: input-fields listed %q for an input declaring type and required\n' "${fields}" >&2
	exit 1
fi

# Failing closed: an input that is not there, a workflow with no dispatch form,
# and a non-scalar value are all non-zero rather than an empty line, because an
# empty line is what "declares no default" looks like to a caller.
status=0
got="$(workflow_input_field "${workflow}" no_such_input default 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: input-field answered %q for an input that does not exist\n' "${got}" >&2
	exit 1
fi

status=0
got="$(workflow_input_fields "${workflow}" no_such_input 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: input-fields answered %q for an input that does not exist\n' "${got}" >&2
	exit 1
fi

fixture "on:
  push:
    branches: [master]
jobs:
  repair:
    steps:
      - uses: actions/checkout@v7"
status=0
got="$(workflow_input_field "${workflow}" dry_run default 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: input-field answered %q for a workflow with no workflow_dispatch\n' "${got}" >&2
	exit 1
fi

fixture "on:
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default:
          - true
jobs:
  repair:
    steps:
      - uses: actions/checkout@v7"
status=0
got="$(workflow_input_field "${workflow}" dry_run default 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: input-field answered %q for a default: that is not a scalar\n' "${got}" >&2
	exit 1
fi

fixture 'on:
  workflow_dispatch:
    inputs:
      dry_run: [not, a, mapping]
jobs:
  repair:
    steps:
      - run: true'
status=0
got="$(workflow_input_field "${workflow}" dry_run default 2>/dev/null)" || status=$?
if ((status == 0)); then
	printf 'FAIL: input-field answered %q for an input that is not a mapping\n' "${got}" >&2
	exit 1
fi

printf 'workflow step parser: all cases passed\n'
