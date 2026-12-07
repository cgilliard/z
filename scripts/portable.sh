#!/bin/sh
# Builds tabminer on this machine for the machines that are too small to
# build it themselves: the seeds and the other hosts.
#
#   scripts/portable.sh          build for each of them
#   scripts/portable.sh x86      for x86-64 hosts only
#   scripts/portable.sh riscv    for RISC-V hosts only
#
# What is built is in target/portable (or in $OUT, if that is set):
#
#   target/portable/x86_64-unknown-linux-gnu/release/tabminer
#   target/portable/riscv64gc-unknown-linux-musl/release/tabminer
#
# The x86-64 build is for any x86-64 machine, not for this machine's
# processor alone: RUSTFLAGS is cleared, so that no "target-cpu=native"
# comes into it. It is linked against the C library of the host it runs
# on, so that host's glibc is to be no older than the newest version the
# build asks for, which is said when it is built.
#
# The RISC-V build is one file with everything in it, linked by the
# compiler's own linker, so it needs no C library or cross linker here
# or there. Its target is added with:
#
#   rustup target add riscv64gc-unknown-linux-musl
set -e
cd "$(dirname "$0")/.."

OUT=${OUT:-target/portable}
X86=x86_64-unknown-linux-gnu
RISCV=riscv64gc-unknown-linux-musl

x86() {
	RUSTFLAGS="" cargo build --release --target-dir "$OUT" --target $X86
	bin=$OUT/$X86/release/tabminer
	echo "$bin"
	# The newest glibc it asks for, if objdump is here to say.
	if command -v objdump >/dev/null 2>&1; then
		glibc=$(objdump -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
		echo "  needs glibc ${glibc:-of any version} or newer on the host"
	fi
}

riscv() {
	if ! rustup target list --installed | grep -qx $RISCV; then
		echo "The $RISCV target is not installed:" >&2
		echo "  rustup target add $RISCV" >&2
		exit 1
	fi
	RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes -C target-feature=+crt-static" \
		cargo build --release --target-dir "$OUT" --target $RISCV
	echo "$OUT/$RISCV/release/tabminer"
}

case "${1:-}" in
"")
	x86
	riscv
	;;
x86) x86 ;;
riscv) riscv ;;
*)
	echo "usage: scripts/portable.sh [x86|riscv]" >&2
	exit 2
	;;
esac
