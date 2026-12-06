#!/bin/sh
# Makes the names of the chain's programs, which are built into the
# node, and says how they come to be in it.
#
#   scripts/setup.sh           make them, and write resources/setup.txt
#   scripts/setup.sh --check   make them, and say whether those that
#                              are built in are the same (1 if not)
#
# The names are what every node knows the chain's programs by: three
# hashes for each size of leaf. They are of the circuits, so they are
# to be made again whenever a circuit is other than it was. Making
# them is some twenty seconds and a gigabyte of memory, which is why
# a node does not make them as it starts, and why this is no part of
# building one.
#
# To have new names in the node:
#
#   1. scripts/setup.sh              writes resources/setup.txt
#   2. cargo build --release         the node is built with that file in it
#   3. commit resources/setup.txt    with the change that it is of
#
# A node that is built without the first step, after a circuit has
# changed, proves no block and takes none, and says so in its log:
# "The names of the chain's programs that are built in are not this
# build's". It does not go another way than the other nodes.
set -e
cd "$(dirname "$0")/.."

run() {
	cargo run --quiet --release --manifest-path tools/Cargo.toml --bin tabsetup -- "$@"
}

case "${1:-}" in
"")
	run resources/setup.txt
	echo
	echo "resources/setup.txt is made. The node has it once it is built again:"
	echo "  cargo build --release"
	echo "and it is to be committed with the change that it is of:"
	echo "  git add resources/setup.txt"
	;;
--check)
	run --check
	;;
*)
	echo "usage: scripts/setup.sh [--check]" >&2
	exit 2
	;;
esac
