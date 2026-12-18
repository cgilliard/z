#!/bin/sh
# Measures the node against another commit, here, in some minutes: the
# scale tests (tests/scale.rs) at a smaller size, of the two, one after
# the other on this machine, and what each measured side by side. So
# that a change is seen to be no slower before it is pushed, and not an
# hour after, from the runs of the scale task (.github/workflows/scale.yml),
# which are then what confirms it, on every system.
#
#   scripts/perf-compare.sh                  this tree against 4587164
#   scripts/perf-compare.sh BASE             against the commit BASE
#   PERF_TESTS="fast headers" scripts/perf-compare.sh   only those
#   PERF_SLOW=0 scripts/perf-compare.sh      not again on two processors
#
# The tests: fast (a node takes a large state), serve (a seed serves its
# blocks to many peers), load (a node is sent transactions), headers (a
# node takes headers), block (a full block is applied). Each is run as
# it is, and those that the processor bounds again on two processors
# only (PERF_SLOW, by default 1): a cost that a fast machine does not
# show, a runner of fewer and slower processors does.
#
# A measure that is worse than the other's by more than PERF_TOLERANCE
# per cent (15) is told of, and the script then fails. What this tree
# is, is what is in it now, changed or not; the other is checked out
# beside it (target/perf/base), and each is built where the other is
# not, so that neither is run as the other was built.
set -e
cd "$(dirname "$0")/.."

BASE=${1:-4587164}
TESTS=${PERF_TESTS:-"fast serve load headers block"}
SLOW=${PERF_SLOW:-1}
TOLERANCE=${PERF_TOLERANCE:-15}
DIR=target/perf
mkdir -p "$DIR"

# The other commit, beside this tree.
if [ -d "$DIR/base" ] && [ "$(git -C "$DIR/base" rev-parse HEAD)" != "$(git rev-parse "$BASE")" ]; then
	git worktree remove --force "$DIR/base"
fi
if [ ! -d "$DIR/base" ]; then
	git worktree add --quiet --detach "$DIR/base" "$BASE"
fi

# Each test: its name in tests/scale.rs, the size it is run at, and
# whether the processor bounds it.
name() {
	case $1 in
		fast) echo a_fresh_node_fast_syncs_a_large_state ;;
		serve) echo a_seed_serves_its_blocks_to_many_peers ;;
		load) echo a_node_takes_a_full_load_of_transactions ;;
		headers) echo a_fresh_node_takes_a_years_headers ;;
		block) echo a_full_block_applies_on_a_large_state ;;
		*) echo "perf-compare.sh: no test '$1'" >&2; exit 1 ;;
	esac
}
size() {
	case $1 in
		fast) echo TABMINER_SCALE_OUTPUTS=20000000 ;;
		serve) echo TABMINER_SCALE_OUTPUTS=2000000 TABMINER_SCALE_SERVED_BLOCKS=2 ;;
		load) echo TABMINER_SCALE_OUTPUTS=2000000 TABMINER_SCALE_LOAD_SECONDS=120 ;;
		headers) echo TABMINER_SCALE_BLOCKS=10000 ;;
		block) echo TABMINER_SCALE_OUTPUTS=2000000 ;;
	esac
}
bound() {
	case $1 in
		fast | headers | load) return 0 ;;
		*) return 1 ;;
	esac
}

# Built first, both, so that the runs measure no building.
build() {
	(cd "$1" && CARGO_TARGET_DIR="$2" cargo test --release --features dev --test scale --no-run --quiet)
}
echo "Building this tree and $BASE..."
build . "$DIR/this-target"
build "$DIR/base" "$DIR/base-target"

# One run of one test, of one tree: its SCALE lines, to a file.
run() { # tree target test mode out
	tree=$1 target=$2 test=$3 mode=$4 out=$5
	pin=""
	[ "$mode" = slow ] && pin="taskset -c 0,1"
	echo "  $test ($mode) of $(basename "$tree" | sed 's/^\.$/this tree/')..."
	(cd "$tree" && env $(size "$test") TABMINER_SCALE_MEMORY_MOST=100000 \
		CARGO_TARGET_DIR="$target" $pin cargo test --release --features dev --test scale --quiet -- \
		--ignored --exact --nocapture "$(name "$test")" 2>&1) | grep '^SCALE ' > "$out" || true
}

results="$DIR/results"
rm -rf "$results"
mkdir -p "$results"
for test in $TESTS; do
	for mode in fast slow; do
		if [ "$mode" = slow ] && { [ "$SLOW" = 0 ] || ! bound "$test"; }; then
			continue
		fi
		run "$DIR/base" "$DIR/base-target" "$test" "$mode" "$results/base-$test-$mode"
		run . "$DIR/this-target" "$test" "$mode" "$results/this-$test-$mode"
	done
done

# Side by side, and what is worse by more than so much.
python3 - "$results" "$TOLERANCE" "$BASE" <<'EOF'
import os, re, sys
results, tolerance, base = sys.argv[1], float(sys.argv[2]), sys.argv[3]
# What is measured, and whether more is better: the rest are times,
# sizes and counts, of which less is.
more = ("headers_a_second", "served_mb_a_second", "taken")
kept = re.compile(
    r"(_secs|_ms|_a_second|peak_own_memory_mb|cpu_percent_of_a_core|^missing$|^taken$)"
)
def read(path):
    out = {}
    if os.path.exists(path):
        for line in open(path):
            parts = line.split()
            if len(parts) == 4:
                try:
                    out[parts[2]] = float(parts[3])
                except ValueError:
                    pass
    return out
worse = []
print(f"\n{'test':16}{'measure':34}{base:>14}{'this':>14}{'change':>10}")
for name in sorted({f[5:] for f in os.listdir(results) if f.startswith("base-")}):
    a, b = read(f"{results}/base-{name}"), read(f"{results}/this-{name}")
    if not b:
        print(f"{name:16}{'(no SCALE lines: the test failed)':34}")
        worse.append((name, "failed"))
        continue
    for key in sorted(set(a) | set(b)):
        if not kept.search(key) or key.endswith("fill_secs") or key.endswith("chain_made_secs"):
            continue
        va, vb = a.get(key), b.get(key)
        if va is None or vb is None:
            continue
        change = "" if va == 0 else f"{(vb - va) / va * 100:+.0f}%"
        flag = ""
        if key == "missing" and vb > 0:
            flag = " WORSE"
        elif va > 0 and key not in ("missing",):
            bad = (va - vb) / va if key.endswith(more) else (vb - va) / va
            # (Times under a second are noise at this size.)
            small = key.endswith("_secs") and max(va, vb) < 1.0
            if bad * 100 > tolerance and not small:
                flag = " WORSE"
        if flag:
            worse.append((name, key))
        print(f"{name:16}{key:34}{va:>14g}{vb:>14g}{change:>10}{flag}")
print()
if worse:
    print(f"Worse than {base} by more than {tolerance:g}%:")
    for name, key in worse:
        print(f"  {name}: {key}")
    sys.exit(1)
print(f"No measure worse than {base} by more than {tolerance:g}%.")
EOF
