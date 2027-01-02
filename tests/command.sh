#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the command `luaebpf` where Lunatik's install is hidden, as the standalone case hides it.
#   - a program file compiles, with no -o into the object named after it, which loads and returns its
#     verdict, and with -o or --output into the one it names, each call into a kernel Lua runtime a
#     line on stdout
#   - a program file named run compiles as ./run and after --
#   - a directory whose name holds a quote serves as it is, as the root of --errors, run and stop and as
#     where a program file compiles beside the copy of luaebpf that compiles it
#   - a program file the compiler refuses, one that cannot be read, a --btf that cannot be read, a
#     --scripts that lacks what the body requires and a -o that cannot be written exit 1 with their
#     message, and leave no object
#   - each wrong command line exits 2 with its message and the usage
#   - --errors prints nothing for a program that has not stopped, then the count and the line of the
#     place it stopped at, 1 and then 2, and exits 1 saying it could not open the pins for a user who
#     cannot read them
#   - --errors prints nothing for a program that stops nowhere, whose link alone is pinned, and exits
#     1 for the same root once its pins are gone, and for a directory that pins nothing
#   - run loads the object the command compiled, pins its maps and its link under the root it is given
#     and attaches it to the device, and stop has the program off the device when it returns, though
#     another pin holds the link, and leaves no root
#   - run attaches every program of an object, an XDP one and a TC one at each hook, and stop has all of
#     them off, though other pins hold their links; it skips where luaebpf.loader's libbpf is older than tcx
#   - run attaches every program of an object with several at one tcx hook, and stop has them off, with
#     CAP_SYS_ADMIN out of the bounding set; it skips where setpriv drops none and where tcx skips
#   - a root under another is a run of its own, which the stop of the one above leaves running
#   - a run of an object that is not there or that the verifier refuses, to a device that is not there,
#     to one that takes the first of the object's two programs and refuses the second, under a root
#     whose parent is not there, or by luaebpf.run with no device, which raises past the load, exits 1
#     with its message, or answers it, and leaves no root and nothing on the device
#   - a run that takes SIGINT, as from Ctrl-C, once its maps are pinned and before it is attached exits
#     1 and leaves no root and nothing on the device
#   - a run that takes SIGKILL there leaves the maps it pinned and no link, and stop takes them down
#     with the root
#   - a run over a root that holds pins exits 1 and leaves the program running there as it was, and one
#     over an empty directory takes it
#   - stop exits 1 with a message for a directory of ordinary files, which it keeps, for an empty one,
#     for one that is not there, and for a user other than root, whose stop takes nothing down, and it
#     goes on to the roots named after one it refuses
#   - luaebpf.links.pins, luaebpf.stop and luaebpf.run, called with one descriptor free, where the pipe of
#     a command takes two, answer nil and that there are too many open files
#
# Usage: sudo bash tests/command.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 16
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"

# the quote in the name breaks a shell command line that luaebpf would paste the root into unquoted
ROOT="$LUAEBPF_PINS/root's"
NOBODY="setpriv --reuid=65534 --regid=65534 --clear-groups"
NOADMIN="setpriv --inh-caps=-sys_admin --bounding-set=-sys_admin"
NOTCX="tcx needs libbpf 1.3.0" # lualoader_open, src/loader.c
# what LUA_INIT takes for a run to get the signal $LUAEBPF_SIGNAL names once its maps are pinned
INTERRUPTED="@$LUAEBPF_SRC/interrupted.host.lua"

cp "$LUAEBPF_SRC"/{pass,report,zerostep,stopper,nowhere,hooks,links}.bpf.lua "$LUAEBPF_WORK/"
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
	local output verdict quoted="$LUAEBPF_WORK/it's"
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
	# luaebpf compiles with its own modules and the program file both under a directory whose name holds a quote
	mkdir "$quoted"
	cp -r "$(luaebpf_installed luaebpf.proto)" "$LUAEBPF_SRC/pass.bpf.lua" "$quoted"
	LUA_PATH_5_5="$quoted/?.lua;$quoted/?/init.lua;;" answers 0 "" "" "$quoted/pass.bpf.lua"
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
		--strip takes no value|--strip=yes pass.bpf.lua
		--errors takes no value|--errors=$ROOT
		--errors takes a root|--errors
		--errors takes nothing after the root|--errors $ROOT $ROOT
		--errors takes no -o, --btf, --scripts or --strip|--errors -o pass.o $ROOT
		--errors takes no -o, --btf, --scripts or --strip|--errors --btf=/sys/kernel/btf/vmlinux $ROOT
		--errors takes no -o, --btf, --scripts or --strip|--errors --scripts=empty $ROOT
		--errors takes no -o, --btf, --scripts or --strip|--errors --strip $ROOT
		run needs --dev|run pass.bpf.o $ROOT
		--dev takes a value|run --dev
		run takes an object and a root|run --dev=$LUAEBPF_DEV pass.bpf.o
		run takes nothing after the root|run --dev=$LUAEBPF_DEV pass.bpf.o $ROOT $ROOT
		run takes an object and a root|run --dev=$LUAEBPF_DEV -- pass.bpf.o
		unknown option -o|run -o pass.bpf.o $ROOT
		unknown option --dev|--dev=$LUAEBPF_DEV pass.bpf.lua
		stop takes a root|stop
		stop takes a root|stop --
		unknown option --dev|stop --dev=$LUAEBPF_DEV $ROOT
	USES
}

# the program file <name> compiled and run by the command, its pins under $ROOT
attach() {
	answers 0 "" "" "$1.bpf.lua"
	answers 0 "" "" run --dev="$LUAEBPF_DEV" "$1.bpf.o" "$ROOT"
}

# one stop of the program the device carries, on a frame of the Ethernet header alone, which no frame
# the device receives is
stop() {
	luaebpf_returned id "$(luaebpf_attached)" data_in "$LUAEBPF_WORK/packet.bin" > /dev/null
}

unattached() { [ -z "$(luaebpf_attached)" ]; }

# stops the run under $ROOT, which ran holds to have the program off the device when it returns
detach() {
	answers 0 "" "" stop "$ROOT"
	awaited unattached || echo "$LUAEBPF_DEV still carries a program"
	rm -rf "$ROOT"
}

# what a run left where it failed or was stopped, or nothing at all
left() {
	[ ! -e "$ROOT" ] || echo "$ROOT is left, holding '$(ls "$ROOT")'"
	unattached || echo "$LUAEBPF_DEV still carries a program"
}

# takes down what a check left, for the next one
sweep() {
	rm -rf "$ROOT" "$LUAEBPF_PINS/held"
	awaited unattached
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

ran() {
	local link="stopper-$LUAEBPF_DEV-link" pinned
	attach stopper
	pinned=$(ls "$ROOT" | tr '\n' ' ')
	[ "$pinned" = "luaebpf_errors luaebpf_errors-lines $link " ] || echo "the run pinned '$pinned'"
	unattached && echo "the run left no program on $LUAEBPF_DEV"
	bpftool link pin pinned "$ROOT/$link" "$LUAEBPF_PINS/held" || echo "the link could not be pinned a second time"
	answers 0 "" "" stop "$ROOT"
	left
	sweep
}

every() {
	local pins pin carried
	attach hooks
	pins=$(ls "$ROOT")
	carried=$(luaebpf_attached | wc -l)
	[ "$carried" -eq 3 ] || echo "$LUAEBPF_DEV carries $carried programs, not 3"
	mkdir "$LUAEBPF_PINS/held"
	for pin in $pins; do
		bpftool link pin pinned "$ROOT/$pin" "$LUAEBPF_PINS/held/$pin" || echo "$pin could not be pinned a second time"
	done
	answers 0 "" "" stop "$ROOT"
	left
	sweep
}

# whether $NOADMIN runs a command without CAP_SYS_ADMIN, the bit 21 of its effective set
droppable() {
	local effective
	effective=$($NOADMIN sed -n 's/^CapEff:\t/0x/p' /proc/self/status 2>/dev/null) &&
		[ $((effective >> 21 & 1)) -eq 0 ]
}

bounded() {
	local carried
	AS=$NOADMIN attach links
	carried=$(luaebpf_attached | wc -l)
	[ "$carried" -eq 8 ] || echo "$LUAEBPF_DEV carries $carried programs, not 8"
	AS=$NOADMIN answers 0 "" "" stop "$ROOT"
	left
	sweep
}

nested() {
	local inner="$ROOT/inner"
	attach stopper
	answers 0 "" "" run --dev="$LUAEBPF_PEER" stopper.bpf.o "$inner"
	answers 0 "" "" stop "$ROOT"
	unattached || echo "$LUAEBPF_DEV still carries a program"
	[ -n "$(luaebpf_attached "$LUAEBPF_PEER")" ] || echo "the stop of $ROOT took the run under it down"
	answers 0 "" "" stop "$inner"
	[ -z "$(luaebpf_attached "$LUAEBPF_PEER")" ] || echo "$LUAEBPF_PEER still carries a program"
	sweep
}

# failed <message> <argument>...: a run with the arguments exits 1 with the message and leaves nothing
failed() {
	local message="$1"
	shift
	answers 1 "" "$message" run "$@"
	left
	sweep
}

undone() {
	answers 0 "" "" stopper.bpf.lua
	answers 0 "" "" pass.bpf.lua
	LUAEBPF_DROP=verdict answers 0 "" "" -o rejected.o stopper.bpf.lua
	failed "*luaebpf: couldn't open none.o: *" --dev="$LUAEBPF_DEV" none.o "$ROOT"
	failed "*luaebpf: *R0 !read_ok*" --dev="$LUAEBPF_DEV" rejected.o "$ROOT"
	failed "*luaebpf: couldn't find device none" --dev=none stopper.bpf.o "$ROOT"
	failed "*luaebpf: couldn't attach drop: *" --dev="$LUAEBPF_DEV" pass.bpf.o "$ROOT"
	failed "luaebpf: mkdir: *" --dev="$LUAEBPF_DEV" stopper.bpf.o "$ROOT/deeper"
	luaebpf_standalone lua5.5 "$LUAEBPF_SRC/nodevice.host.lua" "$LUAEBPF_WORK/stopper.bpf.o" "$ROOT" 2>&1
	left
	sweep
}

interrupted() {
	answers 0 "" "" stopper.bpf.lua
	LUAEBPF_SIGNAL=INT LUA_INIT=$INTERRUPTED failed "luaebpf: *: interrupted!" \
		--dev="$LUAEBPF_DEV" stopper.bpf.o "$ROOT"
}

killed() {
	local pinned
	answers 0 "" "" stopper.bpf.lua
	LUAEBPF_SIGNAL=KILL LUA_INIT=$INTERRUPTED answers 137 "" "" run --dev="$LUAEBPF_DEV" stopper.bpf.o "$ROOT"
	pinned=$(ls "$ROOT" | tr '\n' ' ')
	[ "$pinned" = "luaebpf_errors luaebpf_errors-lines " ] || echo "the killed run left '$pinned'"
	answers 0 "" "" stop "$ROOT"
	left
	sweep
}

held() {
	local first
	mkdir "$ROOT"
	attach stopper
	first=$(luaebpf_attached)
	answers 1 "" "luaebpf: $ROOT already holds pins" run --dev="$LUAEBPF_PEER" stopper.bpf.o "$ROOT"
	[ -z "$(luaebpf_attached "$LUAEBPF_PEER")" ] || echo "the refused run left a program on $LUAEBPF_PEER"
	[ -n "$first" ] && [ "$(luaebpf_attached)" = "$first" ] || echo "the refused run took program '$first' down"
	answers 0 "" "" --errors "$ROOT"
	detach
}

stopped() {
	local empty="$LUAEBPF_WORK/empty" files="$LUAEBPF_WORK/files"
	mkdir "$files"
	touch "$files/ordinary"
	attach stopper
	AS=$NOBODY answers 1 "" "luaebpf: *" stop "$ROOT"
	unattached && echo "a stop by a user other than root took the program down"
	answers 1 "" "luaebpf: couldn't open $files/ordinary: *
luaebpf: $empty has no compiled program running
luaebpf: ls: *" stop "$files" "$empty" none "$ROOT"
	[ -e "$files/ordinary" ] || echo "a stop removed a file that is no pin"
	left
	sweep
}

starved() {
	local answered
	answers 0 "" "" pass.bpf.lua
	mkdir "$ROOT"
	# pass.bpf.o declares no map, so libbpf keeps no descriptor once it has opened it
	answered=$(ulimit -n 32 && luaebpf_standalone lua5.5 "$LUAEBPF_SRC/starved.host.lua" "$LUAEBPF_WORK/pass.bpf.o" \
		"$ROOT" "$LUAEBPF_DEV" 2>&1)
	[ "$(grep -c $'^nil\t.*: Too many open files$' <<< "$answered")" -eq 3 ] ||
		echo "with one descriptor free, the calls answered '$answered'"
	sweep
}

# tcxcase <title> <check>: luaebpf_case over a check that runs a TC program, which skips where the
# loader has no tcx
tcxcase() {
	local output
	output=$("$2")
	grep -qF "$NOTCX" <<< "$output" && { ktap_skip "luaebpf: $1 ($NOTCX)"; return; }
	luaebpf_case "$1" printf %s "$output"
}

luaebpf_case "the command compiles a program file with no Lunatik, and lists its calls into Lua" compiled
luaebpf_case "a program file named run compiles as ./run and after --" namedrun
luaebpf_case "a refused compile exits 1 with its message and leaves no object" refused
luaebpf_case "a wrong command line exits 2 with its message and the usage" misused
luaebpf_case "--errors reports the place a program stopped at, by its line, and pins it cannot open" counted
luaebpf_case "--errors exits 1 for a root with no program, and 0 for a program that stops nowhere" absent
luaebpf_case "run attaches a program compiled with no Lunatik, and stop leaves nothing of it" ran
tcxcase "run attaches every program of an object, and stop has all of them off the device" every
title="run and stop need no CAP_SYS_ADMIN"
if droppable; then
	tcxcase "$title" bounded
else
	ktap_skip "luaebpf: $title (setpriv does not drop it here)"
fi
luaebpf_case "a root under another is a run of its own, which the stop of the one above leaves" nested
luaebpf_case "a run that fails exits 1 and leaves nothing pinned or attached" undone
luaebpf_case "a run interrupted between its load and its attach leaves nothing pinned or attached" interrupted
luaebpf_case "stop takes down the pins a run killed between its load and its attach left" killed
luaebpf_case "a run over a root that holds pins is refused, and what runs there goes on" held
luaebpf_case "stop removes nothing but pins, and goes on past a root it refuses" stopped
luaebpf_case "run, stop and pins answer why their command cannot start" starved

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

