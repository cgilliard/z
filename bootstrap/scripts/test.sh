#!/bin/sh
# scripts/test.sh -- build, then compile each program of tests/ with the
# stdlib, run it, and say which do not do as they are to.
#
# Each is compiled as famc compiles a program (scripts/steps.sh): with the
# library, lib/core.fam, before it; but for NAME.tokens and NAME.tree,
# which are of the program alone.
#
# For each tests/NAME.fam:
#   NAME.err     the error it is to be refused with, as the compiler says
#                it;
#   NAME.tokens  or the tokens it is read into, as the compiler writes
#                them when it is asked to (FAM_DUMP: scripts/steps.sh);
#   NAME.tree    or the tree they are read into, likewise;
#   if there is neither, it is to be compiled, and run:
#   NAME.in      what it is given to read, if anything
#   NAME.out     what it is to write (none, if there is no NAME.out)
#   NAME.status  its exit status (0, if there is no NAME.status)
#   NAME.islands if it is there, it is compiled with islands of small
#                segments, and relays (FAM_ISLANDS: scripts/steps.sh)
#   NAME.test    if it is there, it is compiled with the tests' library,
#                lib/testlib.fam, after lib/core.fam: what is run is its
#                tests (docs/stdlib.md 4.9)
# What is written is held to what is wanted as the shell holds two strings
# (`$(cat FILE)`): the newlines at their ends are not counted.
#
# What it makes is in bin/, as test-NAME and test-NAME.out.  Its exit
# status is 0 if every test does as it is to, and 1 if not.

# needs: what scripts/build.sh needs

set -e

# to the repository's root, from wherever this is run
case $0 in */*) cd "${0%/*}/.." ;; *) cd .. ;; esac || exit 1

sh scripts/build.sh
. scripts/steps.sh

passed=0
failed=0

# failed NAME WHY -- say that NAME did not do as it was to, and why.
failed() {
        echo "FAILED $1: $2"
        failed=$((failed + 1))
}

for t in tests/*.fam; do
        [ -e "$t" ] || continue
        name=${t#tests/}
        name=${name%.fam}
        made=bin/test-$name

        testlib=
        [ -e "tests/$name.test" ] && testlib=lib/testlib.fam

        # refused, as it is to be?
        if [ -e "tests/$name.err" ]; then
                if loaded bin/fam "$made" lib/stdlib.fam lib/core.fam $testlib "$t"; then
                        failed "$name" "compiled; it was to be refused with: $(cat "tests/$name.err")"
                elif [ "$(cat "$made")" != "$(cat "tests/$name.err")" ]; then
                        failed "$name" "refused with:
$(cat "$made")
and not with:
$(cat "tests/$name.err")"
                else
                        passed=$((passed + 1))
                fi
                continue
        fi

        # read into the tokens, or the tree, it is to be?
        for dumped in tokens:0x534E4B54 tree:0x45455254; do
                what=${dumped%%:*}
                [ -e "tests/$name.$what" ] || continue
                FAM_DUMP=${dumped#*:}
                if ! loaded bin/fam "$made" lib/stdlib.fam "$t"; then
                        failed "$name" "not read:
$(cat "$made")"
                elif [ "$(cat "$made")" != "$(cat "tests/$name.$what")" ]; then
                        failed "$name" "read into:
$(cat "$made")
and not into:
$(cat "tests/$name.$what")"
                else
                        passed=$((passed + 1))
                fi
                FAM_DUMP=
                continue 2
        done

        # compiled, and run
        FAM_ISLANDS=
        [ -e "tests/$name.islands" ] && FAM_ISLANDS=1
        if ! loaded bin/fam "$made" lib/stdlib.fam lib/core.fam $testlib "$t"; then
                FAM_ISLANDS=
                failed "$name" "not compiled:
$(cat "$made")"
                continue
        fi
        FAM_ISLANDS=
        given=
        [ -e "tests/$name.in" ] && given=tests/$name.in
        if serial "$made" "$made.out" $given; then status=0; else status=$?; fi
        want_status=0
        [ -e "tests/$name.status" ] && want_status=$(cat "tests/$name.status")
        want_out=
        [ -e "tests/$name.out" ] && want_out=$(cat "tests/$name.out")
        if [ "$status" != "$want_status" ]; then
                failed "$name" "exit status $status, and not $want_status"
        elif [ "$(cat "$made.out")" != "$want_out" ]; then
                failed "$name" "wrote:
$(cat "$made.out")
and not:
$want_out"
        else
                passed=$((passed + 1))
        fi
done

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
