#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the command `luaebpf` where Lunatik's install is hidden, as the standalone case hides it.
#   - a program file compiles, with no -o into the object named after it, which loads and returns its
#     verdict, and with -o or --output into the one it names, each call into a kernel Lua runtime a
#     line on stdout
#   - a program file named run compiles as ./run and after --
#   - a program file the compiler refuses, one that cannot be read, a --btf that cannot be read, a
#     --scripts that lacks what the body requires and a -o that cannot be written exit 1 with their
#     message, and leave no object
#   - each wrong command line exits 2 with its message and the usage
#   - --errors prints nothing for a program that has not stopped, then the count and the line of the
#     place it stopped at, 1 and then 2, and exits 1 saying it could not open the pins for a user who
#     cannot read them
#   - --errors prints nothing for a program that stops nowhere, whose link alone is pinned, and exits
#     1 for the same root once its pins are gone, and for a directory that pins nothing
#
# Usage: sudo bash tests/command.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/lunatik/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 6
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"

ROOT="$LUAEBPF_PINS/root"
NOBODY="setpriv --reuid=65534 --regid=65534 --clear-groups"

cp "$LUAEBPF_SRC"/{pass,report,zerostep,stopper,nowhere}.bpf.lua "$LUAEBPF_WORK/"
cp "$LUAEBPF_SRC/pass.bpf.lua" "$LUAEBPF_WORK/run"
mkdir "$LUAEBPF_WORK/empty"

# answers <status> <stdout> <stderr> <argument>...: the command, run as $AS where it is set, exits
# <status>, prints <stdout> and writes what the pattern <stderr> matches, or what it did is printed
answers() {
	local expected="$1" printed="$2" message="$3" out err status
	shift 3
	# shellcheck disable=SC2086 # $AS is the words of a command
	out=$(cd "$LUAEBPF_WORK" && luaebpf_standalone ${AS:-} luaebpf "$@" 2> "$LUAEBPF_WORK/stderr")
	status=$?
	err=$(< "$LUAEBPF_WORK/stderr")
	# shellcheck disable=SC2053 # $message is a pattern
	[ "$status" -eq "$expected" ] && [ "$out" = "$printed" ] && [[ "$err" = $message ]] ||
		echo "luaebpf $* exited $status, printed '$out' and wrote '$err'"
}

compiled() {
	local output verdict
	answers 0 "" "" pass.bpf.lua
	output=$(luaebpf_loadall pass) || echo "$output"
	verdict=$(luaebpf_verdict pass)
	[ "$verdict" = 2 ] || echo "the object of pass.bpf.lua returned '$verdict', not XDP_PASS"
	answers 0 "report.bpf.lua:15: calls the runtime 'tests_luaebpf/first'
report.bpf.lua:19: calls the runtime 'tests_luaebpf/second'
report.bpf.lua:27: calls the runtime 'tests_luaebpf/second'" "" -o named.o report.bpf.lua
	[ -s "$LUAEBPF_WORK/named.o" ] || echo "-o named.o wrote no object"
	answers 0 "" "" --output=long.o pass.bpf.lua
	[ -s "$LUAEBPF_WORK/long.o" ] || echo "--output=long.o wrote no object"
}

namedrun() {
	local operand
	for operand in "./run" "-- run"; do
		rm -f "$LUAEBPF_WORK/run.o"
		# shellcheck disable=SC2086 # an operand after -- is two words
		answers 0 "" "" $operand
		[ -s "$LUAEBPF_WORK/run.o" ] || echo "luaebpf $operand wrote no run.o"
	done
}

refused() {
	answers 1 "" "luaebpf: zerostep.bpf.lua:12: 'for' step is zero" -o refused.o zerostep.bpf.lua
	answers 1 "" "*luaebpf: none.bpf.lua: lunatic could not compile it" -o refused.o none.bpf.lua
	answers 1 "" "luaebpf: none.btf: *" --btf=none.btf -o refused.o stopper.bpf.lua
	answers 1 "" "luaebpf: *no file 'empty/linux/xdp.lua'*" --scripts=empty -o refused.o pass.bpf.lua
	answers 1 "" "luaebpf: none/pass.o: *" -o none/pass.o pass.bpf.lua
	answers 1 "" "luaebpf: No space left on device" -o /dev/full pass.bpf.lua
	[ ! -e "$LUAEBPF_WORK/refused.o" ] || echo "a refused program file left an object"
}

misused() {
	local message use
	while IFS='|' read -r message use; do
		# shellcheck disable=SC2086 # a use is the words of one command line
		answers 2 "" "luaebpf: $message"$'\n'"usage: luaebpf *" $use
	done <<- USES
		takes a program file|
		takes nothing after the program file|pass.bpf.lua run
		unknown option --object|--object=pass.o pass.bpf.lua
		-o takes a value|-o
		--errors takes no value|--errors=$ROOT
		--errors takes a root|--errors
		--errors takes nothing after the root|--errors $ROOT $ROOT
		--errors takes no -o, --btf or --scripts|--errors -o pass.o $ROOT
		--errors takes no -o, --btf or --scripts|--errors --btf=/sys/kernel/btf/vmlinux $ROOT
		--errors takes no -o, --btf or --scripts|--errors --scripts=empty $ROOT
	USES
}

# the program file <name> compiled by the command, its object loaded with its pins under $ROOT and
# attached to the device
attach() {
	mkdir -p "$ROOT"
	answers 0 "" "" "$1.bpf.lua"
	luaebpf_standalone lua5.5 "$LUAEBPF_SRC/attach.host.lua" "$LUAEBPF_WORK/$1.bpf.o" "$ROOT" \
		"$LUAEBPF_DEV" 2>&1
}

# one stop of the program the device carries, on a frame of the Ethernet header alone, which no frame
# the device receives is
stop() {
	luaebpf_returned id "$(luaebpf_attached)" data_in "$LUAEBPF_WORK/packet.bin" > /dev/null
}

unattached() { [ -z "$(luaebpf_attached)" ]; }

# takes the pins under $ROOT down, whose link the kernel detaches from a work item
detach() {
	rm -rf "$ROOT"
	awaited unattached || echo "$LUAEBPF_DEV still carries a program"
}

counted() {
	local at
	at=$(grep -nF "local kind" "$LUAEBPF_WORK/stopper.bpf.lua" | cut -d: -f1)
	attach stopper
	answers 0 "" "" --errors "$ROOT"
	stop
	answers 0 "1 stopper.bpf.lua:$at: out of bounds" "" --errors "$ROOT"
	stop
	answers 0 "2 stopper.bpf.lua:$at: out of bounds" "" --errors "$ROOT"
	AS=$NOBODY answers 1 "" "luaebpf: couldn't open $ROOT/*" --errors "$ROOT"
	detach
}

absent() {
	local root
	attach nowhere
	answers 0 "" "" --errors "$ROOT"
	detach
	for root in "$ROOT" "$LUAEBPF_WORK"; do
		answers 1 "" "luaebpf: $root has no compiled program running" --errors "$root"
	done
}

luaebpf_case "the command compiles a program file with no Lunatik, and lists its calls into Lua" compiled
luaebpf_case "a program file named run compiles as ./run and after --" namedrun
luaebpf_case "a refused compile exits 1 with its message and leaves no object" refused
luaebpf_case "a wrong command line exits 2 with its message and the usage" misused
luaebpf_case "--errors reports the place a program stopped at, by its line, and pins it cannot open" counted
luaebpf_case "--errors exits 1 for a root with no program, and 0 for a program that stops nowhere" absent

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

