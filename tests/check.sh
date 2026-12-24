#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the check a refusal of the compiler that names its caller's line is written with, without a
# program: the CLI's Lua loads `luaebpf.check` alone.
#   - a condition that holds raises nothing, and its message is not formatted; one that fails in a
#     coroutine whose every function is of the file that checks raises the message with no line
#   - one that fails in a function the file's own body called is refused at the line of that call
# The line of a call from another file is mapget's and types' to hold.
#
# Usage: sudo bash tests/check.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1

CASES=2

cleanup() {
	return 0
}
trap cleanup EXIT

ktap_header
ktap_plan $CASES

lua5.5 "$DIR/searchpath.host.lua" luaebpf.check >/dev/null 2>&1 \
	|| skip_script "luaebpf: luaebpf is not installed; run make and make install"

mark_dmesg

output=$(lua5.5 "$DIR/check.host.lua" 2>&1) \
	|| { comment "$output"; fail "luaebpf: a check that holds, or that fails in a coroutine of its file, raises something else"; }
ktap_pass "luaebpf: a check that holds raises nothing, and one that fails with no caller outside its file names no line"

output=$(lua5.5 "$DIR/ownbody.host.lua" 2>&1)
status=$?
[ $status -ne 0 ] && grep -qF "ownbody.host.lua:14: 1 is refused" <<< "$output" \
	|| { comment "$output"; fail "luaebpf: a check that fails under its file's own body is not refused at the line of the call"; }
ktap_pass "luaebpf: a check that fails under its file's own body is refused at the line of the call"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

