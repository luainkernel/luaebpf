#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the directory `luaebpf --scripts` names, from which a program file's body requires the
# kernel scripts in place of the installed ones, Lunatik's under /lib/modules/lua or, where it is not
# installed, luaebpf's own. The body writes where its crater.class came from beside the object.
#   - a directory laid out as /lib/modules/lua, named relative to where the compile runs, whose
#     linux/xdp.lua gives PASS a value no kernel gives it, read from the directory's luaebpf.sentinel,
#     a name the compiler has no module of, and whose crater.class is a crater/class/init.lua of its
#     own: the body's crater.class is that file, and the program, which returns the action.PASS the
#     body read, returns that value; its linux/bpf.lua and linux/limits.lua, where the compiler reads
#     the stack limit and the bounds of a jump, are the installed ones
#   - luaebpf.compile, called in one process for the installed scripts, then for a directory whose
#     luaebpf.sentinel gives PASS another value and which lacks crater.class, which raises, and then
#     for the first directory, named by its absolute path, reads that directory the third time and
#     writes the object luaebpf --scripts wrote: the modules an earlier body loaded, the one that
#     raised included, are not the next one's; after the one that raises, package.path and
#     package.cpath are what they were before the first
#   - the directory's linux/bpf.lua given a stack limit no frame fits: the program is refused naming
#     that limit, so the compiler's own read of the kernel scripts is the directory's too
#   - once the case removes the directory's crater.class, the module is not found: the message names
#     the directory's paths and none under the installed scripts', which hold one, and no object is
#     written
#   - the compile without --scripts reads the installed scripts, --scripts on a copy of them reads
#     the copy, and the two write the same object
#   - a copy whose linux/xdp.lua lacks action.ABORTED, whose linux/tc.lua lacks action.SHOT or whose
#     linux/bpf.lua lacks func.skb_load_bytes refuses a program of that type naming the script and
#     the entry, one that cannot stop included, and no object is written; so does one whose
#     linux/bpf.lua lacks the whole max, for a program that cannot stop, and one whose linux/bpf.lua
#     lacks func.map_lookup_elem or whose linux/ratelimit.lua lacks default, for a program that stops.
#     The message carries no position of the compiler, and the compile exits 1
#
# Usage: sudo bash tests/scripts.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

SENTINEL=7 # PASS in no kernel's linux.xdp
TIGHT=8    # a stack limit in bytes, below the words every frame reserves

trap cleanup EXIT

luaebpf_start 6
SCRIPTS=$(luaebpf_scripts)

# compile <object> [<option>...]: scripts.bpf.lua compiled into <object> with the options given
compile() {
	local object="$1"
	shift
	( cd "$LUAEBPF_WORK" && luaebpf "$@" -o "$object" "$LUAEBPF_SRC/scripts.bpf.lua" ) 2>&1
}

# the source of the crater.class the last compile's body required
found() {
	cat "$LUAEBPF_WORK/class.txt"
}

dir="$LUAEBPF_WORK/scripts"
mkdir -p "$dir/linux" "$dir/crater/class" "$dir/luaebpf" || fail "luaebpf: the scripts directory could not be made"
echo 'return {action = {PASS = require("luaebpf.sentinel"), ABORTED = 0}}' > "$dir/linux/xdp.lua"
echo "return $SENTINEL" > "$dir/luaebpf/sentinel.lua"
echo 'return function() end' > "$dir/crater/class/init.lua"
cp "$SCRIPTS/linux/bpf.lua" "$SCRIPTS/linux/limits.lua" "$dir/linux/" \
	|| fail "luaebpf: $SCRIPTS/linux/bpf.lua and limits.lua could not be copied"
broken="$LUAEBPF_WORK/broken"
mkdir -p "$broken/linux" "$broken/luaebpf" || fail "luaebpf: the directory lacking crater.class could not be made"
cp "$dir/linux/xdp.lua" "$broken/linux/" || fail "luaebpf: $dir/linux/xdp.lua could not be copied"
echo "return $((SENTINEL + 1))" > "$broken/luaebpf/sentinel.lua"

output=$(compile "$LUAEBPF_WORK/scripts.bpf.o" --scripts=scripts) \
	|| { comment "$output"; fail "luaebpf: scripts.bpf.lua did not compile through --scripts"; }
[ "$(found)" = "@scripts/crater/class/init.lua" ] || fail "luaebpf: crater.class is read from $(found), not $dir"
output=$(luaebpf_loadall scripts) || { comment "$output"; fail "luaebpf: the object did not load"; }
verdict=$(luaebpf_verdict scripts)
[ "$verdict" = "$SENTINEL" ] || fail "luaebpf: the program returned '$verdict', not the PASS $dir gives"
ktap_pass "luaebpf: the body requires the kernel scripts from the directory --scripts names"

output=$(cd "$LUAEBPF_WORK" && lua5.5 "$LUAEBPF_SRC/recompile.host.lua" "$LUAEBPF_SRC/scripts.bpf.lua" "$dir" \
	"$broken" "$LUAEBPF_WORK/again.bpf.o" 2>&1) \
	|| { comment "$output"; fail "luaebpf: scripts.bpf.lua did not compile again in one process"; }
[ "$(found)" = "@$dir/crater/class/init.lua" ] \
	|| fail "luaebpf: the third compile in one process reads crater.class from $(found), not $dir"
cmp -s "$LUAEBPF_WORK/again.bpf.o" "$LUAEBPF_WORK/scripts.bpf.o" \
	|| fail "luaebpf: the third compile in one process writes another object than luaebpf --scripts"
ktap_pass "luaebpf: a compile reads its own kernel scripts, not those an earlier compile in its process loaded"

echo "return {max = {STACK = $TIGHT}}" > "$dir/linux/bpf.lua"
output=$(compile "$LUAEBPF_WORK/tight.bpf.o" --scripts="$dir")
[ $? -ne 0 ] && grep -qF "over the $TIGHT eBPF allows" <<< "$output" && [ ! -e "$LUAEBPF_WORK/tight.bpf.o" ] \
	|| { comment "$output"; fail "luaebpf: the stack limit is not the one the --scripts directory gives"; }
ktap_pass "luaebpf: a function is held to the stack limit the --scripts directory gives"

rm -r "$dir/crater"
output=$(compile "$LUAEBPF_WORK/missing.bpf.o" --scripts="$dir")
[ $? -ne 0 ] && grep -qF "module 'crater.class' not found" <<< "$output" \
	&& grep -qF "no file '$dir/crater/class.lua'" <<< "$output" && ! grep -qF "$SCRIPTS/" <<< "$output" \
	&& [ ! -e "$LUAEBPF_WORK/missing.bpf.o" ] \
	|| { comment "$output"; fail "luaebpf: a module the --scripts directory lacks is read elsewhere"; }
ktap_pass "luaebpf: a module the --scripts directory lacks is not found, and $SCRIPTS is not read"

output=$(compile "$LUAEBPF_WORK/default.bpf.o") \
	|| { comment "$output"; fail "luaebpf: scripts.bpf.lua did not compile"; }
[ "$(found)" = "@$SCRIPTS/crater/class.lua" ] || fail "luaebpf: crater.class is read from $(found), not $SCRIPTS"
cp -r "$SCRIPTS" "$LUAEBPF_WORK/copy" || fail "luaebpf: $SCRIPTS could not be copied"
output=$(compile "$LUAEBPF_WORK/copy.bpf.o" --scripts="$LUAEBPF_WORK/copy") \
	|| { comment "$output"; fail "luaebpf: scripts.bpf.lua did not compile through --scripts on a copy"; }
[ "$(found)" = "@$LUAEBPF_WORK/copy/crater/class.lua" ] || fail "luaebpf: crater.class is read from $(found), not the copy"
cmp -s "$LUAEBPF_WORK/copy.bpf.o" "$LUAEBPF_WORK/default.bpf.o" \
	|| fail "luaebpf: --scripts on a copy of $SCRIPTS writes another object"
ktap_pass "luaebpf: --scripts on a copy of $SCRIPTS reads the copy and writes the object $SCRIPTS gives"

# predates <script> <entry> <program file>: a copy of $SCRIPTS whose linux/<script>.lua lacks <entry>,
# a whole table or one entry of it, refuses the program file naming both, exits 1 and writes no object
predates() {
	local script="$1" entry="$2" program="$3" copy="$LUAEBPF_WORK/predates" output
	rm -rf "$copy" && cp -r "$SCRIPTS" "$copy" || fail "luaebpf: $SCRIPTS could not be copied"
	sed -i "/^$script\.${entry/./..}\>/d" "$copy/linux/$script.lua" # the ".." is the [" before an entry
	output=$(cd "$LUAEBPF_WORK" && luaebpf --scripts="$copy" -o "$LUAEBPF_WORK/predates.bpf.o" \
		"$LUAEBPF_SRC/$program" 2>&1)
	[ $? -eq 1 ] && grep -qxF "luaebpf: $copy/linux/$script.lua carries no '$entry': the kernel scripts under $copy predate the compiler" \
		<<< "$output" && [ ! -e "$LUAEBPF_WORK/predates.bpf.o" ] \
		|| { comment "$output"; fail "luaebpf: a linux/$script.lua without $entry does not refuse $program"; }
}
predates xdp action.ABORTED scripts.bpf.lua
predates tc action.SHOT nonlinear.bpf.lua
predates bpf func.skb_load_bytes nonlinear.bpf.lua
predates bpf max scripts.bpf.lua
predates bpf func.map_lookup_elem stopper.bpf.lua
predates ratelimit default stopper.bpf.lua
ktap_pass "luaebpf: kernel scripts that lack a table or an entry the compile reads refuse every program that reads it"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

