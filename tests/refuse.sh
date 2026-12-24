#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests every construct the phase 1 subset refuses. Each row is a program file of its own,
# written here so that the message and the line it must name sit beside the source that
# provokes them, and asserted three ways: the exact message, the non-zero exit, and that no
# object was left behind.
#
# The rows are the runtime table and its constructor, a write through an upvalue to a global, to
# a table of the body and to a field of a map, a runtime string operation, a closure, a
# vararg function, pcall, a coroutine, a metatable, an unresolvable global and an unresolvable
# field of a compile-time module, which are one opcode and read back as what the source says, a
# call through an unresolvable value, a table of the body indexed by a value the compiler does not
# hold, a field of a table the function builds given a boolean from a register, the context and a
# string the body holds, alone and joined with another, '..', '#', a method call, a return of two
# values, a call whose arguments are all another call returns, one with more arguments than the
# function was compiled with, a tail call, an upvalue assignment, a to-be-closed variable, a generic
# for, a for whose limit is nil, while, repeat,
# a goto backwards, with no loop, back over a counted for and to the head of its body, a
# program declared with an argument beyond the context, arithmetic on a boolean at each shape the
# emitter checks on its own: the two opcodes the VM follows with no metamethod, a binary opcode with both
# operands live, one whose result is written over the operand it read, and a shift whose constant is on
# the left; arithmetic on a nil, which is a local declared without a value; the two comparisons a
# join leaves undecidable, where a register carries one of several types and its bits say which
# for none of them, and for that reason a verdict that may be nil; arithmetic on such a join, a
# test of one and an ordered comparison of one, each refusal naming the type the join holds first
# and what else it may be, arithmetic on a join of three types, which names the other two, nil
# last, and on one that holds no nil, and a test of a join of nil and the context, a type the
# compiler declares after nil and names before it; and what the host adds, since
# the body runs in the CLI's Lua: a float its libraries return, as a value, as a field of a table
# and as the default verdict, a float literal, which lunatic refuses to parse, a C function, which
# has no bytecode, in a call the body returns, which leaves no line to name, and in one of a line of
# its own, and a function the CLI's Lua compiled from a string, which lunatic never saw;
# a map key or value the compiler holds that its spec does not pack, where the kernel's bpf.map
# raises in string.pack: a key in a register and as the small index a GETI carries, and a value;
# and xdp.program and tc.program called with no default verdict, with options and with none, at
# the line of the program's function rather than the call's.
#
# A function with a jump past the off of struct bpf_insn, an s16, is refused at the line it is
# defined at, the program's or a callee's, with the instructions it compiles to; six rows hold it
# to its jumps and not to its length:
#   - a function whose furthest jump is out of reach backwards, the last stop's to the function's
#     tail, and one of a read less, every jump in reach, which compiles
#   - a function whose furthest jump is one instruction out of reach forwards, an if's over its
#     body, and one whose jump spans the 32767 a jump reaches, which compiles
#   - a counted for whose jump back to its body spans the 32768 a jump reaches backwards, which
#     compiles
#   - a callee out of reach backwards
# The instructions each compiles to are asserted: where a lowering changes, the row fails, and its
# function is sized again to the same span. Those of a function that compiles are read by size, and
# its row skips where size is not installed.
#
# Usage: sudo bash tests/refuse.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

ROWS=70

luaebpf_start $ROWS

# every row is one compiled function, so the header and the trailer are the same for all of them
program() {
	local name="$1" body="$2" preamble="${3:-}" params="${4:-ctx}"
	{
		echo 'local xdp = require("bpf.xdp")'
		echo 'local action = require("linux.xdp").action'
		echo "$preamble"
		echo "return xdp.program(function($params)"
		echo "$body"
		echo 'end, {default = action.PASS})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
}

row() {
	local name="$1" message="$2"
	shift 2
	program "$name" "$@"
	luaebpf_refused "$name" "$message"
}

row table_new "table_new.bpf.lua:5: a table constructor cannot run in the kernel" \
	$'\tlocal t = {1, 2}\n\treturn t[1]'
row table_write "table_write.bpf.lua:6: a table cannot be written in a compiled function" \
	$'\tlocal t = ports\n\tt[1] = 2\n\treturn 0' 'local ports = {}'
row table_field "table_field.bpf.lua:5: a table cannot be written in a compiled function" \
	$'\tports.x = 2\n\treturn 0' 'local ports = {}'
row global_write "global_write.bpf.lua:5: a global cannot be assigned in a compiled function" \
	$'\tcounter = 1\n\treturn 0'
row map_field "map_field.bpf.lua:6: a map key is a number here" \
	$'\tflows.x = 1\n\treturn 0' \
	$'local map = require("bpf.map")\nlocal flows = map.hash("flows", {key = "I4", value = "I4", entries = 8})'
row string_op "string_op.bpf.lua:5: '..' cannot be applied in a compiled function" \
	$'\tlocal s = name .. "x"\n\treturn #s' 'local name = "a"'
row length "length.bpf.lua:5: '#' cannot be applied in a compiled function" \
	$'\tlocal n = #ports\n\treturn n' 'local ports = {1, 2}'
row closure "closure.bpf.lua:5: a closure cannot be created in a compiled function" \
	$'\tlocal f = function() return 1 end\n\treturn f()'
row vararg "vararg.bpf.lua:4: a vararg function cannot be compiled" \
	$'\tlocal n = select("#", ...)\n\treturn n' '' '...'
row pcall_ "pcall_.bpf.lua:5: 'pcall' is not a Lua function this program file declares" \
	$'\tlocal ok = pcall(ctx)\n\treturn 0'
row coroutine_ "coroutine_.bpf.lua:5: 'wrap' is not a Lua function this program file declares" \
	$'\tlocal c = wrap(ctx)\n\treturn 0' 'local wrap = coroutine.wrap'
row metatable "metatable.bpf.lua:5: a method call cannot be compiled" \
	$'\tlocal v = proxy:get()\n\treturn v' 'local proxy = setmetatable({}, {__index = function() end})'
row unknown_global "unknown_global.bpf.lua:5: global 'nowhere' is not a compile-time value" \
	$'\treturn nowhere'
row unknown_field "unknown_field.bpf.lua:5: 'action.TYPO' is not a compile-time value" \
	$'\treturn action.TYPO'
row unknown_call "unknown_call.bpf.lua:5: a call through a value the compiler cannot resolve" \
	$'\tlocal v = ctx(1)\n\treturn v'
row context "context.bpf.lua:5: a context has no value in the kernel here" \
	$'\treturn ctx'
row held_string "held_string.bpf.lua:5: a string has no value in the kernel here" \
	$'\treturn name' 'local name = "a"'
row join_held "join_held.bpf.lua:7: a compile-time value has no value in the kernel here" \
	$'\tlocal v = a\n\tif one < 2 then v = b end\n\treturn v' 'local one, a, b = 1, "a", "b"'
row unknown_index "unknown_index.bpf.lua:6: 'ports' is indexed by a value the compiler cannot resolve" \
	$'\tlocal queue = ctx:queue()\n\tlocal v = ports[queue]\n\treturn v' 'local ports = {1, 2}'
row boolfield "boolfield.bpf.lua:6: a map key or value field is a number here" \
	$'\tlocal yes = true\n\tlocal key = {a = yes}\n\treturn 0'
row self_call "self_call.bpf.lua:5: a method call cannot be compiled" \
	$'\tlocal v = ports:len()\n\treturn v' 'local ports = {}'
row manyresults "manyresults.bpf.lua:5: a compiled function returns at most one value" \
	$'\treturn 1, 2'
row manyvalues "manyvalues.bpf.lua:5: a call with a variable number of values cannot be compiled" \
	$'\tlocal v = double(double(1))\n\treturn v' 'local function double(x) return x + x end'
row morearguments "morearguments.bpf.lua:5: 'double' is called with 2 arguments and compiled with 1" \
	$'\tlocal v = double(1) + double(1, 2)\n\treturn v' 'local function double(x) return x + x end'
row tailcall "tailcall.bpf.lua:5: a tail call cannot be compiled" \
	$'\treturn double(1)' 'local function double(x) return x + x end'
row setupvalue "setupvalue.bpf.lua:5: an upvalue cannot be assigned in a compiled function" \
	$'\tcount = 5\n\treturn count' 'local count = 0'
row toclose "toclose.bpf.lua:5: a to-be-closed variable cannot be compiled" \
	$'\tlocal h <close> = handle\n\treturn 0' 'local handle = setmetatable({}, {__close = function() end})'
row generic_for "generic_for.bpf.lua:5: a generic 'for' cannot be compiled" \
	$'\tfor k, v in next, ports do return v end\n\treturn 0' 'local ports = {1}'
row nillimit "nillimit.bpf.lua:6: 'for' takes numbers, not a nil" \
	$'\tlocal limit\n\tfor i = 1, limit do return i end\n\treturn 0'
row while_ "while_.bpf.lua:7: 'while', 'repeat' and a 'goto' backwards are not compiled yet" \
	$'\tlocal n = 0\n\twhile n < 4 do\n\t\tn = n + 1\n\tend\n\treturn n'
row repeat_ "repeat_.bpf.lua:8: 'while', 'repeat' and a 'goto' backwards are not compiled yet" \
	$'\tlocal n = 0\n\trepeat\n\t\tn = n + 1\n\tuntil n > 3\n\treturn n'
row goto_back "goto_back.bpf.lua:8: 'while', 'repeat' and a 'goto' backwards are not compiled yet" \
	$'\tlocal n = 0\n\t::again::\n\tn = n + 1\n\tif n < 4 then goto again end\n\treturn n'
row goto_for "goto_for.bpf.lua:8: 'while', 'repeat' and a 'goto' backwards are not compiled yet" \
	$'\tlocal s = 0\n\t::again::\n\tfor i = 1, 3 do s = s + i end\n\tif s < 10 then goto again end\n\treturn s'
row goto_head "goto_head.bpf.lua:9: 'while', 'repeat' and a 'goto' backwards are not compiled yet" \
	$'\tlocal s = 0\n\tfor i = 1, 3 do\n\t\t::top::\n\t\ts = s + i\n\t\tif s < 5 then goto top end\n\tend\n\treturn s'
row twoargs "twoargs.bpf.lua:4: a program takes one argument, the context" \
	$'\treturn extra' '' 'ctx, extra'
row unmbool "unmbool.bpf.lua:6: attempt to perform arithmetic on a boolean value" \
	$'\tlocal b = true\n\treturn -b'
row bnotbool "bnotbool.bpf.lua:6: attempt to perform arithmetic on a boolean value" \
	$'\tlocal b = true\n\treturn ~b'
row addbool "addbool.bpf.lua:6: attempt to perform arithmetic on a boolean value" \
	$'\tlocal b = true\n\treturn b + one' 'local one = 1'
row aliasbool "aliasbool.bpf.lua:5: attempt to perform arithmetic on a boolean value" \
	$'\tlocal v = true + 1\n\treturn v'
row shlbool "shlbool.bpf.lua:6: attempt to perform arithmetic on a boolean value" \
	$'\tlocal b = true\n\treturn 3 << b'
row nilarith "nilarith.bpf.lua:6: attempt to perform arithmetic on a nil value" \
	$'\tlocal v\n\treturn v + one' 'local one = 1'
row join_number "join_number.bpf.lua:7: a number that may be nil cannot be compared with a number here" \
	$'\tlocal v\n\tif one < 2 then v = 7 end\n\treturn v == 7' 'local one = 1'
row join_join "join_join.bpf.lua:8: a boolean that may be nil cannot be compared with a boolean that may be nil here" \
	$'\tlocal v, w\n\tif one < 2 then v = false end\n\tif one > 2 then w = false end\n\treturn v == w' \
	'local one = 1'
row join_arith "join_arith.bpf.lua:7: attempt to perform arithmetic on a number that may be nil" \
	$'\tlocal v\n\tif one < 2 then v = 7 end\n\treturn v + one' 'local one = 1'
row join_three "join_three.bpf.lua:8: attempt to perform arithmetic on a number that may be a boolean or nil" \
	$'\tlocal v\n\tif one < 2 then v = 7 end\n\tif one > 5 then v = true end\n\treturn v + one' 'local one = 1'
row join_boolean "join_boolean.bpf.lua:7: attempt to perform arithmetic on a number that may be a boolean" \
	$'\tlocal v = 7\n\tif one > 5 then v = true end\n\treturn v + one' 'local one = 1'
row join_truth "join_truth.bpf.lua:7: a number that may be nil has no truth value in a compiled function" \
	$'\tlocal v\n\tif one < 2 then v = 7 end\n\tif v then return 1 end\n\treturn 0' 'local one = 1'
row join_context "join_context.bpf.lua:7: a context that may be nil has no truth value in a compiled function" \
	$'\tlocal c\n\tif one < 2 then c = ctx end\n\tif c then return 1 end\n\treturn 0' 'local one = 1'
row join_order "join_order.bpf.lua:7: attempt to compare a number that may be nil with a number" \
	$'\tlocal v\n\tif one < 2 then v = 7 end\n\tif v < 7 then return 1 end\n\treturn 0' 'local one = 1'
row maybenil "maybenil.bpf.lua:7: the verdict may be nil here; test it first" \
	$'\tlocal v\n\tif one < 2 then v = 7 end\n\treturn v' 'local one = 1'
row float "float.bpf.lua:5: 'half' is a float, which a compiled function cannot hold" \
	$'\treturn half' 'local half = math.sqrt(4)'
row literal "literal.bpf.lua:3: malformed number near '.5'" $'\treturn half' 'local half = 2.5'
row floatfield "floatfield.bpf.lua:5: 'half' is a float, which a compiled function cannot hold" \
	$'\treturn sizes.half' 'local sizes = {half = math.sqrt(4)}'
row outsidekey "outsidekey.bpf.lua:6: the map key -1 does not fit 'I4'" \
	$'\tlocal v = flows[-1]\n\tif v then return v end\n\treturn 0' \
	$'local map = require("bpf.map")\nlocal flows = map.hash("flows", {key = "I4", value = "I4", entries = 8})'
row outsideindex "outsideindex.bpf.lua:6: the map key 200 does not fit 'i1'" \
	$'\tlocal v = small[200]\n\tif v then return v end\n\treturn 0' \
	$'local map = require("bpf.map")\nlocal small = map.hash("small", {key = "i1", value = "I4", entries = 8})'
row outsidevalue "outsidevalue.bpf.lua:6: the map value 4294967296 does not fit 'I4'" \
	$'\tflows[1] = 0x100000000\n\treturn 0' \
	$'local map = require("bpf.map")\nlocal flows = map.hash("flows", {key = "I4", value = "I4", entries = 8})'

# compiled <name> <n> <body>: the row the compiler takes, to <n> instructions of eight bytes
compiled() {
	local name="$1" expected="$2" body="$3" title="luaebpf: $1 compiles to $2 instructions" output count
	command -v size > /dev/null || { ktap_skip "$title (size is not installed)"; return; }
	program "$name" "$body"
	output=$(luaebpf_written "$name" 2>&1) || { comment "$output"; ktap_fail "$title"; return; }
	count=$(size -A "$LUAEBPF_WORK/$name.bpf.o" | awk '$1 == "xdp" {print $2 / 8}')
	[ "$count" = "$expected" ] || { comment "it compiles to '$count'"; ktap_fail "$title"; return; }
	ktap_pass "$title"
}

repeated() {
	yes "$2" | head -n "$1"
}

# <n> reads of the packet, whose stops' blocks follow the function's tail, each with a jump back to it
reads() {
	printf '\tlocal s = 0\n'
	repeated "$1" $'\ts = s + p:getbyte(1)'
}

# adds <opening> <n> [<statements>]: the block <opening> opens over <n> additions and the statements
# given, with no check that may stop
adds() {
	printf '\tlocal s = #p\n\t%s\n' "$1"
	repeated "$2" $'\t\ts = s + 1'
	printf '%s\tend\n' "${3:-}"
}

PACKET=$'\tlocal p = ctx:packet()\n'
VERDICT=$'\n\tif s > 100 then return action.DROP end\n\treturn action.PASS'
SPANS="instructions, and a jump in it spans more than the 32767 a jump reaches"

row jump_back "jump_back.bpf.lua:4: the function compiles to 51808 $SPANS" "$PACKET$(reads 1057)$VERDICT"
compiled reach_back 51759 "$PACKET$(reads 1056)$VERDICT"
# an addition is four instructions and the two locals three, so the first if spans 32768, the second 32767
row jump_forward "jump_forward.bpf.lua:4: the function compiles to 32787 $SPANS" \
	"$PACKET$(adds 'if s > 100 then' 8192)$VERDICT"
compiled reach_forward 32786 \
	"$PACKET$(adds 'if s > 100 then' 8191 $'\t\tlocal a = 1\n\t\tlocal b = 2\n')$VERDICT"
# the two assignments are three, so the for's jump back spans 32768
compiled reach_loop 32794 \
	"$PACKET$(adds 'for i = 1, 2 do' 8189 $'\t\tlocal a = 1\n\t\ts = 1\n')$VERDICT"
row jump_callee "jump_callee.bpf.lua:3: the function compiles to 50745 $SPANS" \
	"$PACKET"$'\tlocal s = sum(p)'"$VERDICT" $'local function sum(p)\n'"$(reads 1057)"$'\n\treturn s\nend'

cp "$LUAEBPF_SRC/floatdefault.bpf.lua" "$LUAEBPF_WORK/"
luaebpf_refused floatdefault "floatdefault.bpf.lua:9: xdp.program's default verdict is not an XDP action"

# a constructor called with no default verdict, the function defined lines above the call, so the
# refusal names the line of the program's function rather than the call's
defaultless() {
	local name="$1" message="$2" module="$3" call="$4"
	{
		echo "local $module = require(\"bpf.$module\")"
		echo ''
		echo 'local function program(_)'
		echo '	return 0'
		echo 'end'
		echo ''
		echo "return $call"
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$message"
}

defaultless nodefault "nodefault.bpf.lua:3: xdp.program's default verdict is not an XDP action" xdp \
	'xdp.program(program, {name = "nodefault"})'
defaultless noopts "noopts.bpf.lua:3: xdp.program's default verdict is not an XDP action" xdp \
	'xdp.program(program)'
defaultless tcnodefault "tcnodefault.bpf.lua:3: tc.program's default verdict is not a TC action" tc \
	'tc.program(program, {egress = true})'
defaultless tcnoopts "tcnoopts.bpf.lua:3: tc.program's default verdict is not a TC action" tc \
	'tc.program(program)'

cp "$LUAEBPF_SRC/cfunction.bpf.lua" "$LUAEBPF_WORK/"
luaebpf_refused cfunction "xdp.program takes a Lua function"
luaebpf_declared cprogram "xdp.program takes a Lua function" \
	'local program = xdp.program(string.len, {default = action.PASS})'

cp "$LUAEBPF_SRC/loaded.bpf.lua" "$LUAEBPF_WORK/"
luaebpf_refused loaded '[string "return function(ctx) return 2 end"]:1: a compiled function is defined in the program file'

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

