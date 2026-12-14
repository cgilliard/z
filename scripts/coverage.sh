#!/bin/sh
# Runs the tests and reports how much of the code they run.
#
#   scripts/coverage.sh           a table, a line to each file
#   scripts/coverage.sh --lines   the same, and the lines that no test runs
#   scripts/coverage.sh --html    a report to browse, in target/llvm-cov/html
#   scripts/coverage.sh --html-again   that report, of what was last run
#
# It needs cargo-llvm-cov and the LLVM tools of the toolchain:
#   cargo install cargo-llvm-cov
#   rustup component add llvm-tools
set -e
cd "$(dirname "$0")/.."

if ! cargo llvm-cov --version >/dev/null 2>&1; then
	echo "coverage.sh: cargo-llvm-cov is not installed:" >&2
	echo "  cargo install cargo-llvm-cov" >&2
	echo "  rustup component add llvm-tools" >&2
	exit 1
fi

# The build is made for speed, as a release is, with the checks that a
# build for the tests has (the `coverage` profile of Cargo.toml).
#
# What is run is the tests that are run with every change, on every
# system, and no others: the slow ones have tasks of their own
# (.github/workflows/ci.yml), and what they alone run is for a quick
# test to run.
#
# They are run by as many processes as there are processors, each a
# share of them, one test at a time. In this build each thing that is
# run is counted in a place in memory, the same for every thread of a
# process: and tests that are threads of one process, as they are when
# they are run as ever, wait on each other for those places, most of all
# the many that sign, and are several times as long about it.
jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
run() {
	cargo llvm-cov clean --workspace
	# (Built here, once: and what tests there are, told.)
	tests="$(mktemp)"
	cargo llvm-cov --profile coverage --no-report -- --list --format terse >"$tests"
	shares="$(mktemp)"
	sed -n 's/: test$//p' "$tests" | sort | awk -v n="$jobs" '
		{ share[NR % n] = share[NR % n] " " $0 }
		END { for (at = 0; at < n; at++) if (share[at] != "") print share[at] }
	' >"$shares"
	xargs -P "$jobs" -L 1 \
		cargo llvm-cov --profile coverage --no-report -- --test-threads 1 --exact \
		<"$shares"
	rm -f "$tests" "$shares"
}

# What is told of: all but the file of the long scenarios, which is of
# the tests alone and is run by none of these.
report() {
	cargo llvm-cov report --profile coverage \
		--ignore-filename-regex 'src/scenarios\.rs$' "$@"
}

case "${1:-}" in
"")
	run
	report
	;;
--lines)
	run
	report --show-missing-lines
	;;
--html)
	run
	report --html
	echo "The report is in target/llvm-cov/html/index.html"
	;;
--html-again)
	report --html
	;;
*)
	echo "usage: scripts/coverage.sh [--lines | --html | --html-again]" >&2
	exit 2
	;;
esac
