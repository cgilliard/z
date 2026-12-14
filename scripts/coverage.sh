#!/bin/sh
# Runs the tests and reports how much of the code they run.
#
#   scripts/coverage.sh           a table, a line to each file
#   scripts/coverage.sh --lines   the same, and the lines that no test runs
#   scripts/coverage.sh --html    a report to browse, in target/llvm-cov/html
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
# The tests, and then those of the slow ones that tell of code that the
# others do not run: what the nodes do of each other's chains and
# states, and what the stores do when the power is lost. (The rest of
# the slow ones measure how long things take, which is nothing to go by
# here, or prove what those below prove.) What all ran is told together.
slow="sync::test:: server::scenarios:: pagefile::test:: pagetrie::test::"

# What a node does under load, with nothing else run beside it: it
# measures how long the node is about things, and is not to wait on the
# other tests for the processor.
load="server::test::server_load"

# And those that prove blocks, each a process of its own, as many at
# once as there are processors. A proof is made by one thread in this
# build (src/par.rs), and tests in one process count in the same places
# in memory as its threads would: so they are apart.
proofs="chained::test::chained_blocks chained::test::chained_named
chained::test::chained_policies chains::test::chains_proven
leaf::test::leaf_wrapped node::test::node_joined node::test::node_stepped
recursion::test::recursion_proven signed::test::signed_proven
table::test::table_main worked::test::worked_main"
jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
run() {
	cargo llvm-cov clean --workspace
	cargo llvm-cov --profile coverage --no-report
	# shellcheck disable=SC2086
	cargo llvm-cov --profile coverage --no-report -- --ignored $slow
	cargo llvm-cov --profile coverage --no-report -- --ignored --exact "$load"
	# shellcheck disable=SC2086
	printf '%s\n' $proofs | xargs -P "$jobs" -I '{}' \
		cargo llvm-cov --profile coverage --no-report -- --ignored --exact '{}'
}

case "${1:-}" in
"")
	run
	cargo llvm-cov report --profile coverage
	;;
--lines)
	run
	cargo llvm-cov report --profile coverage --show-missing-lines
	;;
--html)
	run
	cargo llvm-cov report --profile coverage --html
	echo "The report is in target/llvm-cov/html/index.html"
	;;
*)
	echo "usage: scripts/coverage.sh [--lines | --html]" >&2
	exit 2
	;;
esac
