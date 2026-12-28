#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the clock a program reads, `linux.time(clock.MONOTONIC)`, by programs that drop while an entry
# of an LRU hash, the time it was written at, is younger than BOUND, and pass once it is not. Nothing
# deletes an entry.
#   - a TC and an XDP program whose first run writes the entry drop on that run and on the next one, and
#     pass after the bound
#   - so does an XDP program whose first run is on one CPU and the others on another; skipped on a host
#     with one CPU
#   - an XDP program drops while the entry a kernel script wrote, the time Lunatik's `linux.time` gave
#     it, is younger than the bound, and passes after it; skipped where Lunatik is not installed
#   - a call with no argument, after one that left MONOTONIC in the register its argument takes, a call
#     with another clock or with one the program computes, and a call in the body are refused with
#     their messages and lines
# The compiles read the kernel scripts luaebpf installs: the linux.bpf of an installed Lunatik may lack
# ktime_get_ns.
#
# Usage: sudo bash tests/time.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

LUAEBPF_RUNS="stamper"
trap cleanup EXIT

BOUND=5 # seconds, above what the runs before the wait take
OK=0    # TC_ACT_OK
SHOT=2  # TC_ACT_SHOT
DROP=1  # XDP_DROP
PASS=2  # XDP_PASS

luaebpf_start 8
command -v taskset > /dev/null || skip_script "luaebpf: taskset is not installed"
SCRIPTS="$(luaebpf_installed luaebpf.proto)/standalone/scripts"
# luaebpf_start's frame says IPv4 and holds no IPv4 header, which a kernel may refuse to run a TC program on
head -c 14 /dev/zero > "$LUAEBPF_WORK/packet.bin"

# verdict <cpu> <program>: the verdict of one run of the program on the CPU, called in a subshell, which
# is what taskset moves
verdict() {
	taskset -cp "$1" "$BASHPID" > /dev/null
	luaebpf_verdict "$2"
}

# owed <verdicts> <expected>: what the runs of a program returned where it is not what they owe
owed() {
	[ "$1" = "$2" ] || echo "the runs returned '$1', not '$2'"
}

cp "$LUAEBPF_SRC/time.bpf.lua" "$LUAEBPF_WORK/"
output=$(luaebpf_written time --scripts="$SCRIPTS" 2>&1) ||
	{ comment "$output"; fail "luaebpf: time.bpf.lua did not compile"; }
output=$(luaebpf_loadall time) || { comment "$output"; fail "luaebpf: time.bpf.lua did not verify"; }
command -v lunatik > /dev/null && luaebpf_started tests_luaebpf/stamper

tc=$(verdict 0 tcdenier)
xdp=$(verdict 0 xdpdenier)
crossed=$(verdict 0 crossed)
tc="$tc $(verdict 0 tcdenier)"
xdp="$xdp $(verdict 0 xdpdenier)"
crossed="$crossed $(verdict 1 crossed)"
stamped=$(verdict 0 stamped)
sleep "$BOUND"
tc="$tc $(verdict 0 tcdenier)"
xdp="$xdp $(verdict 0 xdpdenier)"
crossed="$crossed $(verdict 1 crossed)"
stamped="$stamped $(verdict 0 stamped)"
lunatik stop tests_luaebpf/stamper > /dev/null 2>&1
rm -rf "$LUAEBPF_PINS"

luaebpf_case "a TC program drops while its entry is younger than the bound, and passes after" \
	owed "$tc" "$SHOT $SHOT $OK"
luaebpf_case "an XDP program drops while its entry is younger than the bound, and passes after" \
	owed "$xdp" "$DROP $DROP $PASS"
if [ "$(nproc)" -lt 2 ]; then
	ktap_skip "luaebpf: the host has one CPU"
else
	luaebpf_case "a time written on one CPU is as old on another" owed "$crossed" "$DROP $DROP $PASS"
fi
luaebpf_scriptcase "a time a kernel script wrote is as old to a program" owed "$stamped" "$DROP $PASS"

# row <name> <line> <message> <body> [<declaration>]: a program of that body, from line 7, in a file whose
# fifth line is the declaration, is refused at the line with the message
row() {
	local name="$1" line="$2" message="$3" body="$4" declaration="${5:-}"
	{
		echo 'local xdp    = require("bpf.xdp")'
		echo 'local linux  = require("linux")'
		echo 'local clock  = require("linux.clock")'
		echo 'local action = require("linux.xdp").action'
		echo "$declaration"
		echo 'return xdp.program(function(ctx)'
		echo "$body"
		echo $'\treturn action.PASS\nend, {default = action.PASS})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$name.bpf.lua:$line: $message" --scripts="$SCRIPTS"
}

CLOCK="linux.time reads linux.clock.MONOTONIC here, and no other clock"
row noclock 8 "$CLOCK" $'\tlinux.time(clock.MONOTONIC)\n\tlocal now = linux.time()'
row otherclock 7 "$CLOCK" $'\tlocal now = linux.time(clock.BOOTTIME)'
row computedclock 8 "$CLOCK" $'\tlocal queue = ctx:queue()\n\tlocal now = linux.time(queue)'
row bodyclock 5 "linux.time is called in a compiled function, not in the body" '' \
	'local start = linux.time(clock.MONOTONIC)'

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

