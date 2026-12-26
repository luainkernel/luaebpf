#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests links.attach of luaebpf.links, which places the programs of a loaded object on a device's tcx
# chains and names the pins of their links. The programs of links.bpf.lua are attached from
# links.host.lua to the suite's device, beside three it attached before: left and right, in that order,
# at ingress and gate at egress. Each chain is read with bpftool, in the order the hook runs it.
#   - with no place, first, second and third follow right at ingress, in the order their file declares
#     them, and out follows gate at egress
#   - with "before" alone they run ahead of left, in the same order, and out ahead of gate
#   - with "after" alone they follow right, and out follows gate
#   - after left's link, and before right's, they run between the two, in the same order
#   - the loader's programs answers no id and no object for a program before its load, and after it the
#     id of the program its link's pin holds, for an XDP program and a TC one at each hook
#   - an XDP program given a place is refused by its name, which ends the attach: the program before it
#     stays on its chain, its link pinned, and the one after it is not attached
# Skips on a kernel whose configuration lacks tcx, and where luaebpf's loader names a libbpf older
# than tcx.
#
# Usage: sudo bash tests/links.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

THERE="$LUAEBPF_PINS/there"
ADDED="first,out,second,third"
TRIO="first,second,third"

luaebpf_start 7
option=$(lacking CONFIG_NET_XGRESS) && skip_script "luaebpf: the kernel lacks $option"
lua5.5 "$LUAEBPF_SRC/relink.host.lua" hastcx || skip_script "luaebpf: the loader has no tcx"
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"
output=$(luaebpf_compile links) || { comment "$output"; fail "luaebpf: links.bpf.lua did not compile"; }

# attach <root> <names> [<where> [<pin>]]: what links.host.lua prints as it attaches the programs <names>
# lists, their links pinned under <root>
attach() {
	local root="$1"
	shift
	mkdir -p "$root"
	lua5.5 "$LUAEBPF_SRC/links.host.lua" "$LUAEBPF_WORK/links.bpf.o" "$root" "$LUAEBPF_DEV" "$@" 2>&1
}

# the names of the programs on the device's tcx chain at the hook, in its order
chain() {
	bpftool net show dev "$LUAEBPF_DEV" | awk -v hook="tcx/$1" '$2 == hook {print $3}' | xargs
}

# attached <names> [<where> [<pin>]]: attaches the programs, reads what that left and undoes it
attached() {
	output=$(attach "$LUAEBPF_ROOT" "$@")
	status=$?
	ingress=$(chain ingress)
	egress=$(chain egress)
	pins=$(ls "$LUAEBPF_ROOT" | tr '\n' ' ')
	luaebpf stop "$LUAEBPF_ROOT" > /dev/null 2>&1
	rm -rf "$LUAEBPF_ROOT"
}

# chained <ingress> <egress>: what differs from the names each chain owes, or nothing
chained() {
	[ "$ingress" = "$1" ] || echo "tcx ingress runs '$ingress', not '$1'"
	[ "$egress" = "$2" ] || echo "tcx egress runs '$egress', not '$2'"
}

# placed <title> <ingress> <egress> <names> [<where> [<pin>]]: the case passes where the programs attach
# and each chain runs the names it owes
placed() {
	local title="$1" expected=("$2" "$3") wrong
	shift 3
	attached "$@"
	wrong=$(
		[ "$status" -eq 0 ] || echo "the attach exited $status: $output"
		chained "${expected[@]}")
	luaebpf_case "$title" printf %s "$wrong"
}

output=$(attach "$THERE" left,right,gate) || { comment "$output"; fail "luaebpf: the programs before did not attach"; }

placed "with no place, the programs run last on each hook's chain, in their file's order" \
	"left right first second third" "gate out" "$ADDED"
placed "with before alone, they run first on each hook's chain, in the same order" \
	"first second third left right" "out gate" "$ADDED" before
placed "with after alone, they run last on each hook's chain, in the same order" \
	"left right first second third" "gate out" "$ADDED" after
placed "after a link, they run right after its program, in the same order" \
	"left first second third right" gate "$TRIO" after "$THERE/left-$LUAEBPF_DEV-link"
placed "before a link, they run right before its program, in the same order" \
	"left first second third right" gate "$TRIO" before "$THERE/right-$LUAEBPF_DEV-link"

attached out,driver,first
wrong=$(
	[ "$status" -eq 0 ] || echo "the attach exited $status"
	[ "$(cut -f1,2 <<< "$output")" = $'out\t-\ndriver\t-\nfirst\t-' ] &&
		! awk '$3 !~ /^[0-9]+$/ || $3 != $4' <<< "$output" | grep -q . ||
		echo "the programs, their ids before and after the load and the pinned ones are '$output'")
luaebpf_case "programs answers no id and no object before the load, and after it the id each link's pin holds" printf %s "$wrong"

attached out,driver,first before
wrong=$(
	[ "$status" -eq 1 ] && [ "$output" = "couldn't attach driver: an XDP program takes no place" ] ||
		echo "the attach exited $status: $output"
	[ "$pins" = "out-$LUAEBPF_DEV-link " ] || echo "the refused attach left the pins '$pins'"
	chained "left right" "out gate")
luaebpf_case "a refused program ends the attach by its name, and the one before it stays pinned" printf %s "$wrong"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

