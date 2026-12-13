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

# The tests, and then those of the slow ones that an instrumented build
# is not too long at: what the nodes do of each other's chains and
# states, and what the stores do when the power is lost. (Some five
# minutes more. The rest of the slow ones prove blocks, which is hours
# of it so built, or measure how long things take, which is nothing
# to go by here.) What both ran is told together.
slow="sync::test:: server::scenarios:: pagefile::test:: pagetrie::test::"
run() {
	cargo llvm-cov clean --workspace
	cargo llvm-cov --no-report
	# shellcheck disable=SC2086
	cargo llvm-cov --no-report -- --ignored $slow
}

case "${1:-}" in
"")
	run
	cargo llvm-cov report
	;;
--lines)
	run
	cargo llvm-cov report --show-missing-lines
	;;
--html)
	run
	cargo llvm-cov report --html
	echo "The report is in target/llvm-cov/html/index.html"
	;;
*)
	echo "usage: scripts/coverage.sh [--lines | --html]" >&2
	exit 2
	;;
esac
