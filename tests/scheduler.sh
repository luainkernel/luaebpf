#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the sched_ext scheduler a program file declares through bpf.scx. The case only compiles;
# Lunatik's tests/luaebpf/scheduler.sh registers one through `lunatik run`.
#   - a scheduler named as its file, whose init reads a map, divides by what it read and loops up to
#     the quotient, compiles into an object with a .struct_ops.link section, whose one relocation
#     names init's function, renamed from the scheduler's variable, and init returns -1 where it stops
#   - refused, each with its message: a second scheduler, a name that is no C identifier, one a map
#     took, an init that is no Lua function, that takes an argument, that returns a boolean, a
#     value that may be nil or one no s32 holds, that calls the runtime, and a device program beside
#     the scheduler, declared after it and before it
# Skips where the kernel's BTF carries no sched_ext_ops, which the compiler reads.
#
# Usage: sudo bash tests/scheduler.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 13
command -v readelf >/dev/null || skip_script "luaebpf: readelf is not installed"
bpftool btf dump file /sys/kernel/btf/vmlinux | grep -q "STRUCT 'sched_ext_ops'" \
	|| skip_script "luaebpf: the kernel has no sched_ext"

output=$(luaebpf_compile scheduler) || { comment "$output"; fail "luaebpf: scheduler.bpf.lua did not compile"; }
relocations=$(readelf -rW "$LUAEBPF_WORK/scheduler.bpf.o" | sed -n '/\.rel\.struct_ops\.link/,/^$/p')
# binutils 2.38 prints R_BPF_64_64 as R_BPF_INSN_64
[ "$(grep -cE 'R_BPF_(INSN|64)_64' <<< "$relocations")" = 1 ] \
	&& grep -qE 'R_BPF_(INSN|64)_64 .* scheduler_2$' <<< "$relocations" \
	|| { comment "$relocations"; fail "luaebpf: the init member is not relocated to init's function"; }
ktap_pass "luaebpf: a scheduler's init is relocated to its function, renamed from the scheduler"

# `r0 = -1` of either byte order, whose opcode is the first byte and whose immediate is all ones
readelf -x struct_ops/init "$LUAEBPF_WORK/scheduler.bpf.o" | grep -q 'b7000000 ffffffff' \
	|| fail "luaebpf: init does not return -1 where it stops"
ktap_pass "luaebpf: a scheduler's init returns -1 where it stops"

# program <name> <message> <body>: a program file of these lines after the requires is refused
program() {
	{
		echo 'local scx = require("bpf.scx")'
		echo 'local xdp = require("bpf.xdp")'
		echo 'local map = require("bpf.map")'
		echo 'local PASS = require("linux.xdp").action.PASS'
		echo 'local function zero() return 0 end'
		echo "$3"
	} > "$LUAEBPF_WORK/$1.bpf.lua"
	luaebpf_refused "$1" "$2"
}

# init <name> <message> <params> <body>: a scheduler whose init is that function
init() {
	program "$1" "$1.bpf.lua:$2" "return scx.scheduler{name = \"sched\", init = function($3) $4 end}"
}

program second "luaebpf: a program file declares one scheduler" \
	$'scx.scheduler{name = "one", init = zero}\nreturn scx.scheduler{name = "two", init = zero}'
program hyphen "luaebpf: a scheduler name is a C identifier, not 'my-sched'" \
	'return scx.scheduler{name = "my-sched", init = zero}'
program mapname "luaebpf: 'sched' is declared twice" \
	$'map.array("sched", {key = "I4", value = "I4", entries = 1})\nreturn scx.scheduler{name = "sched", init = zero}'
program noinit "luaebpf: scx.scheduler takes a Lua function" 'return scx.scheduler{name = "sched"}'
init argument "6: a program takes no argument" task 'return 0'
init boolean "6: the verdict may be a boolean here; return an action" '' 'return false'
init maybenil "6: the verdict may be nil here; test it first" '' 'local v if PASS < 3 then v = 7 end return v'
init wide "6: the verdict 4294967296 is not an s32" '' 'return 1 << 32'
program runtime "runtime.bpf.lua:8: a call into the runtime passes the context, which the program's parameter does not hold" \
	$'local r = require("lunatik").runtime("x")\nreturn scx.scheduler{name = "sched", init = function()\n\tlocal v = r:run(1)\n\tif v then return v end\n\treturn 0\nend}'
program deviceafter "deviceafter.bpf.lua:7: xdp.program's file declares a scheduler" \
	$'scx.scheduler{name = "sched", init = zero}\nreturn xdp.program(function(_) return PASS end, {default = PASS})'
program devicebefore "devicebefore.bpf.lua:5: scx.scheduler's file declares a device program" \
	$'xdp.program(function(_) return PASS end, {default = PASS})\nreturn scx.scheduler{name = "sched", init = zero}'

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

