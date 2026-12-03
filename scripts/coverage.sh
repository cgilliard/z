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

case "${1:-}" in
"")
	cargo llvm-cov
	;;
--lines)
	cargo llvm-cov --show-missing-lines
	;;
--html)
	cargo llvm-cov --html
	echo "The report is in target/llvm-cov/html/index.html"
	;;
*)
	echo "usage: scripts/coverage.sh [--lines | --html]" >&2
	exit 2
	;;
esac
