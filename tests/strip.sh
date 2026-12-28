#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the object `luaebpf --strip` writes, of a program file that calls a function of a module it
# requires.
#   - it holds no line of the two files and neither of the directories they are in, and the object
#     compiled without --strip holds lines of both files and both directories
#   - it loads, and the kernel keeps the file's name and the line of the program's code
#   - a stop logs and counts the file's name and the line, in the program file and in the module
#   - under --strip too, a program file the compiler refuses is named by its path
#
# Usage: sudo bash tests/strip.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 4

BOUNDS="out of bounds"             # as luadata_checkbounds raises it, in Lunatik's lib/luadata.c
DIVIDE="attempt to divide by zero" # as Lua's luaV_idiv raises it, in lvm.c

cp "$LUAEBPF_SRC"/{strip,zerostep}.bpf.lua "$LUAEBPF_WORK/"

# quoted <file>: the lines of <file> the object holds as strings of its own; a line of three bytes or
# fewer could be other bytes of the object
quoted() {
	tr '\0' '\n' < "$LUAEBPF_WORK/strip.bpf.o" | LC_ALL=C grep -axF -f <(grep -E '.{4}' "$1")
}

# held: a line for each file the object quotes and for each directory it names
held() {
	local file dir
	for file in "$LUAEBPF_WORK/strip.bpf.lua" "$LUAEBPF_SCRIPTS/divider.lua"; do
		quoted "$file" > /dev/null && echo "a line of ${file##*/}"
	done
	for dir in "$LUAEBPF_WORK" "$LUAEBPF_SCRIPTS"; do
		grep -qaF -- "$dir/" "$LUAEBPF_WORK/strip.bpf.o" && echo "$dir"
	done
}

unquoted() {
	local whole
	luaebpf_written strip 2>&1
	whole=$(held)
	[ "$whole" = "a line of strip.bpf.lua
a line of divider.lua
$LUAEBPF_WORK
$LUAEBPF_SCRIPTS" ] || echo "the object compiled without --strip holds '$whole'"
	luaebpf_written strip --strip 2>&1
	held
}

# where <file> <pattern>: the name of <file> and the line <pattern> matches
where() {
	echo "${1##*/}:$(grep -nF -- "$2" "$1" | cut -d: -f1)"
}

READ=$(where "$LUAEBPF_WORK/strip.bpf.lua" "packet:getbyte(eth.HLEN)")
DIVISION=$(where "$LUAEBPF_SCRIPTS/divider.lua" "SHARE // parts")

loaded() {
	local dump
	luaebpf_loadall strip > "$LUAEBPF_WORK/load" || cat "$LUAEBPF_WORK/load"
	dump=$(bpftool prog dump xlated pinned "$LUAEBPF_PINS/past" linum 2>&1)
	grep -qF "[file:${READ%:*} line_num:${READ#*:} " <<< "$dump" || echo "the kernel keeps no $READ: $dump"
}

stopped() {
	luaebpf_logs past "$READ: $BOUNDS"
	luaebpf_logs zero "$DIVISION: $DIVIDE"
}

luaebpf_case "a stripped object holds no source line and no directory" unquoted
luaebpf_case "a stripped object loads with its file's name and its line numbers" loaded
luaebpf_logcase "a stop of a stripped object names its file and its line" stopped
luaebpf_case "a refusal of a stripped compile names the program file's path" \
	luaebpf_refuses zerostep "$LUAEBPF_WORK/zerostep.bpf.lua:12: 'for' step is zero" --strip

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

