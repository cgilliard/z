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
# What is run is the tests that are run with every change, and those of
# the slow ones that are minutes at the most so built. The long
# scenarios of nodes, and the proofs of whole blocks, are not: they are
# an hour and more of it, and are run for what they show, apart
# (.github/workflows/ci.yml). What they alone run is for a quick test
# to run.

# What a node does under load, with nothing else run beside it: it
# measures how long the node is about things, and is not to wait on the
# other tests for the processor.
load="server::test::server_load"

# Those that prove the parts of a block, each a process of its own, as
# many at once as there are processors. A proof is made by one thread in
# this build (src/par.rs), and tests in one process count in the same
# places in memory as its threads would: so they are apart.
proofs="chains::test::chains_proven node::test::node_joined
node::test::node_stepped recursion::test::recursion_proven
signed::test::signed_proven table::test::table_main
worked::test::worked_main"
jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
run() {
	cargo llvm-cov clean --workspace
	cargo llvm-cov --profile coverage --no-report
	cargo llvm-cov --profile coverage --no-report -- --ignored --exact "$load"
	# shellcheck disable=SC2086
	printf '%s\n' $proofs | xargs -P "$jobs" -I '{}' \
		cargo llvm-cov --profile coverage --no-report -- --ignored --exact '{}'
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
