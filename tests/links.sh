#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests luaebpf.links: attach, which places the programs of a loaded object on a device's tcx chains and
# names the pins of their links, and the calls on a run's devices. The programs of links.bpf.lua are attached from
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
#   - beside a run named by its root, which holds first and second between left and right, a program goes
#     before its first or after its last, and one at the hook where it has none is refused by its name
#   - once that run holds a gate at egress too, between the gate attached first and one attached after it,
#     third and out go before its first or after its last, each on the chain of its own hook
# The calls on a run's devices, driven from devices.host.lua, extend a run to the device's peer, whose name
# holds a dot, and to a third device. The run holds right and then first, while its pins, listed by name, are
# first and then right. All the calls are made before any verdict is given. After a call the case reads the
# pins of each device the run holds and the programs at the tcx ingress of the three devices.
#   - extend refuses a device the run holds and a root with no run, and leaves the run as it was
#   - an extend whose second device is absent leaves none of its links on the first
#   - an extend puts both programs on the peer, before the run there, in their file's order
#   - once the first device has lost the link of first, an extend to the third device takes both programs
#     from the peer, which still holds both
#   - leave takes the run off two devices and not off the peer
#   - leave refuses a device the run does not hold, and every device it holds, with nothing detached
#   - detachall takes the programs off and leaves each pin, as pins lists them
#   - the path of a link's pin, named as a root, is refused and not read as a run
#   - an extend of a run of an XDP program and a TC one at egress puts on the third device the programs the
#     first one runs
# Skips on a kernel whose configuration lacks tcx, and where luaebpf's loader names a libbpf older
# than tcx.
#
# Usage: sudo bash tests/links.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

LUAEBPF_PEER=tests_luaebpf.1
THIRD=tests_luaebpf2
trap 'ip link del "$THIRD" 2>/dev/null; cleanup' EXIT

THERE="$LUAEBPF_PINS/there"
BESIDE="$LUAEBPF_PINS/beside"
BEYOND="$LUAEBPF_PINS/beyond"
EMPTY="$LUAEBPF_PINS/empty"
ADDED="first,out,second,third"
TRIO="first,second,third"

ip link del "$THIRD" 2>/dev/null
luaebpf_start 21
option=$(lacking CONFIG_NET_XGRESS) && skip_script "luaebpf: the kernel lacks $option"
lua5.5 "$LUAEBPF_SRC/relink.host.lua" hastcx || skip_script "luaebpf: the loader has no tcx"
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"
ip link add "$THIRD" type veth || fail "luaebpf: the case could not create $THIRD"
output=$(luaebpf_compile links) || { comment "$output"; fail "luaebpf: links.bpf.lua did not compile"; }

# attach <root> <names> [<where> [<pin or root>]]: what links.host.lua prints as it attaches the programs <names>
# lists, their links pinned under <root>
attach() {
	local root="$1"
	shift
	mkdir -p "$root"
	lua5.5 "$LUAEBPF_SRC/links.host.lua" "$LUAEBPF_WORK/links.bpf.o" "$root" "$LUAEBPF_DEV" "$@" 2>&1
}

# chain <hook> [<device>]: the names of the programs on the device's tcx chain at the hook, in its order
chain() {
	bpftool net show dev "${2:-$LUAEBPF_DEV}" | awk -v hook="tcx/$1" '$2 == hook {print $3}' | xargs
}

# attached <names> [<where> [<pin or root>]]: attaches the programs, reads what that left and undoes it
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

# placed <title> <ingress> <egress> <names> [<where> [<pin or root>]]: the case passes where the programs attach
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

output=$(attach "$BESIDE" first,second after "$THERE/left-$LUAEBPF_DEV-link") ||
	{ comment "$output"; fail "luaebpf: the run to go beside did not attach"; }
placed "before a run, a program goes right before the run's first" \
	"left third first second right" gate third before "$BESIDE"
placed "after a run, a program goes right after the run's last" \
	"left first second third right" gate third after "$BESIDE"

attached out after "$BESIDE"
wrong=$(
	[ "$status" -eq 1 ] && [ "$output" = "couldn't attach out: $BESIDE has no program at $LUAEBPF_DEV's tcx egress" ] ||
		echo "the attach exited $status: $output"
	chained "left first second right" gate)
luaebpf_case "a place beside a run with no program at the hook is refused" printf %s "$wrong"

output=$(attach "$BESIDE" gate && attach "$BEYOND" gate) ||
	{ comment "$output"; fail "luaebpf: the programs at egress did not attach"; }
placed "before a run with links at both hooks, each program goes right before its first at that hook" \
	"left third first second right" "gate out gate gate" third,out before "$BESIDE"
placed "after a run with links at both hooks, each program goes right after its last at that hook" \
	"left first second third right" "gate gate out gate" third,out after "$BESIDE"

luaebpf stop "$THERE" "$BESIDE" "$BEYOND" > /dev/null 2>&1

# over <function> <argument>...: what the call of luaebpf.links prints, each pin without its directory
over() {
	lua5.5 "$LUAEBPF_SRC/devices.host.lua" "$@" 2>&1 | sed "s|$LUAEBPF_ROOT/\([^ ]*-link\)|\1|g"
}

# the devices the run holds, and the tcx ingress of each device of the case
state() {
	local device
	over devices "$LUAEBPF_ROOT"
	for device in "$LUAEBPF_DEV" "$LUAEBPF_PEER" "$THIRD"; do
		echo "$device runs $(chain ingress "$device")"
	done
}

# owed <title> <got> <line>...: the case passes where <got> is the lines
owed() {
	local title="$1" got="$2" expected
	shift 2
	expected=$(printf '%s\n' "$@")
	luaebpf_case "$title" printf %s "$([ "$got" = "$expected" ] || echo "got '$got', not '$expected'")"
}

output=$(attach "$LUAEBPF_ROOT" right,first) || { comment "$output"; fail "luaebpf: the run did not attach"; }
output=$(attach "$BESIDE" left) || { comment "$output"; fail "luaebpf: the run to go beside did not attach again"; }
output=$(over extend "$BESIDE" "$LUAEBPF_PEER")
[ -z "$output" ] || { comment "$output"; fail "luaebpf: the run to go beside did not reach $LUAEBPF_PEER"; }
mkdir "$EMPTY"

refused=$(over extend "$LUAEBPF_ROOT" "$LUAEBPF_PEER,$LUAEBPF_DEV"
	over extend "$EMPTY" "$LUAEBPF_PEER"
	state)
pinned=$(over devices "$BESIDE/left-$LUAEBPF_DEV-link")
failed=$(over extend "$LUAEBPF_ROOT" "$LUAEBPF_PEER,absent"; state)
extended=$(over extend "$LUAEBPF_ROOT" "$LUAEBPF_PEER" before "$BESIDE"; state)
bpftool link detach pinned "$LUAEBPF_ROOT/first-$LUAEBPF_DEV-link"
rm "$LUAEBPF_ROOT/first-$LUAEBPF_DEV-link"
fullest=$(over extend "$LUAEBPF_ROOT" "$THIRD"; state)
left=$(over leave "$LUAEBPF_ROOT" "$LUAEBPF_DEV,$THIRD"; state)
last=$(over leave "$LUAEBPF_ROOT" "$LUAEBPF_PEER,$LUAEBPF_DEV"
	over leave "$LUAEBPF_ROOT" "$LUAEBPF_PEER"
	state)
detached=$(over detachall "$LUAEBPF_ROOT"; over pins "$LUAEBPF_ROOT"; state)
luaebpf stop "$LUAEBPF_ROOT" "$BESIDE" > /dev/null 2>&1

output=$(attach "$LUAEBPF_ROOT" driver,out) || { comment "$output"; fail "luaebpf: the XDP run did not attach"; }
hooked=$(over extend "$LUAEBPF_ROOT" "$THIRD"; luaebpf_attached "$THIRD")
running=$(luaebpf_attached)
luaebpf stop "$LUAEBPF_ROOT" > /dev/null 2>&1

PEERPINS="first-tests_luaebpf%1-link right-tests_luaebpf%1-link"
before=("$LUAEBPF_DEV first-$LUAEBPF_DEV-link right-$LUAEBPF_DEV-link"
	"$LUAEBPF_DEV runs right first left" "$LUAEBPF_PEER runs left" "$THIRD runs ")
after=("$LUAEBPF_PEER $PEERPINS"
	"$LUAEBPF_DEV runs left" "$LUAEBPF_PEER runs right first left" "$THIRD runs ")
owed "an extension to a device the run holds, and one of no run, are refused" "$refused" \
	"$LUAEBPF_ROOT already runs on $LUAEBPF_DEV" "$EMPTY runs on no device" "${before[@]}"
owed "an extension that fails leaves none of its new links" "$failed" "couldn't find device absent" "${before[@]}"
owed "a run extended to a second device, before a run there, holds both" "$extended" \
	"$LUAEBPF_PEER $PEERPINS" "${before[0]}" \
	"$LUAEBPF_DEV runs right first left" "$LUAEBPF_PEER runs right first left" "$THIRD runs "
owed "an extension takes the programs of the device that holds them all" "$fullest" \
	"$LUAEBPF_PEER $PEERPINS" "$LUAEBPF_DEV right-$LUAEBPF_DEV-link" "$THIRD first-$THIRD-link right-$THIRD-link" \
	"$LUAEBPF_DEV runs right left" "$LUAEBPF_PEER runs right first left" "$THIRD runs right first"
owed "a run taken off some of its devices stays on the other" "$left" "${after[@]}"
owed "a run is not taken off a device it does not hold, nor off its last" "$last" \
	"$LUAEBPF_ROOT does not run on $LUAEBPF_DEV" "$LUAEBPF_ROOT would run on no device" "${after[@]}"
owed "the links of a run are all detached, and their pins stay" "$detached" \
	"${PEERPINS% *}" "${PEERPINS#* }" "${after[0]}" \
	"$LUAEBPF_DEV runs left" "$LUAEBPF_PEER runs left" "$THIRD runs "
owed "the pin of a link is refused as a root" "$pinned" "$BESIDE/left-$LUAEBPF_DEV-link is no directory"
owed "an extension takes an XDP program and one at egress" "$hooked" "${running:-two programs on $LUAEBPF_DEV}"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

