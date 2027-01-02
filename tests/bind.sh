#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests functions bound to a kernel helper by a row of the table a program file gives
# `luaebpf.emit.helper.bind`, as `linux.jiffies` is to `jiffies64`.
#   - an XDP program whose first run keeps the count of ticks passes, and drops on the run a second later by
#     the ticks between the two, which neither the nanoseconds of a clock nor a count read once would give
#   - a row naming a helper linux.bpf does not carry is refused, naming it
# The compiles read the kernel scripts luaebpf installs.
#
# Usage: sudo bash tests/bind.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

DROP=1 # XDP_DROP
PASS=2 # XDP_PASS

luaebpf_start 2
SCRIPTS="$(luaebpf_installed luaebpf.proto)/standalone/scripts"

cp "$LUAEBPF_SRC/bind.bpf.lua" "$LUAEBPF_WORK/"
output=$(luaebpf_written bind --scripts="$SCRIPTS" 2>&1) ||
	{ comment "$output"; fail "luaebpf: bind.bpf.lua did not compile"; }
output=$(luaebpf_loadall bind) || { comment "$output"; fail "luaebpf: bind.bpf.lua did not verify"; }

first=$(luaebpf_verdict ticked)
sleep 1
second=$(luaebpf_verdict ticked)
rm -rf "$LUAEBPF_PINS"

ticks() {
	[ "$first $second" = "$PASS $DROP" ] || echo "the runs returned '$first $second', not '$PASS $DROP'"
}
luaebpf_case "a function a row binds reads what its helper answers" ticks

{
	echo 'local xdp = require("bpf.xdp")'
	echo 'local action = require("linux.xdp").action'
	echo 'local linux = require("luaebpf.emit.helper").bind("linux", {'
	echo $'\tnosuch = {helper = "nosuch", takes = {}, answers = require("luaebpf.emit.abstract").INT},'
	echo '})'
	echo 'return xdp.program(function(_) linux.nosuch() return action.PASS end, {default = action.PASS})'
} > "$LUAEBPF_WORK/nosuch.bpf.lua"
luaebpf_refused nosuch "carries no 'func.nosuch'" --scripts="$SCRIPTS"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

