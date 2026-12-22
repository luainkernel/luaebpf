#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests a run on a device whose name holds a dot, which a link's pin spells `%`, since bpffs refuses
# a dot in a name (bpf_lookup, kernel/bpf/inode.c). The device is one end of the case's veth pair,
# under a name of 15 bytes, the most a device's name takes, and the program calls no kernel script.
#   - `lunatik run --dev` on it attaches the program and pins its link as `<program>-<device>-link`,
#     the dot spelled `%`, and nothing else
#   - the loader's `linkinfo` finds the program through that pin, and its `link` attaches the same
#     program to the other end, whose name holds no dot, beside the first
#   - the loader's `detach` of that pin takes the program off the device, whose pin is then removed,
#     and the other end keeps its program and its pin
#   - `lunatik stop` then takes the program off the other end and leaves no pin
# Every step runs before the first verdict, and each verdict reads what its step answered, the pins
# left and the program each end carries.
#
# Usage: sudo bash tests/device.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/lunatik/tests/lib.sh || exit 1
source "$DIR/common.sh"

LUAEBPF_DEV=tests_luaebpf.0
LUAEBPF_RUNS=nowhere
trap cleanup EXIT

SCRIPT=tests_luaebpf/nowhere
ROOT="$LUAEBPF_ROOT/nowhere"
PROGRAM=luaebpf_error_2 # the name nowhere.bpf.lua's program takes in the object (count.sh)
DOTTED="$PROGRAM-tests_luaebpf%0-link"
PLAIN="$PROGRAM-$LUAEBPF_PEER-link"

luaebpf_start 4
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"
output=$(luaebpf_stage nowhere) || { comment "$output"; fail "luaebpf: nowhere.bpf.lua did not compile"; }

# after <command>...: what the command prints and its exit status, then the pins of the run and the
# program each end carries
after() {
	"$@" 2>&1
	echo "exit $?"
	ls "$ROOT" 2>/dev/null
	echo "$LUAEBPF_DEV $(luaebpf_attached)"
	echo "$LUAEBPF_PEER $(luaebpf_attached "$LUAEBPF_PEER")"
}

# row <title> <got> <line>...: the case passes where <got> is the lines
row() {
	local title="$1" got="$2"
	shift 2
	[ "$got" = "$(printf '%s\n' "$@")" ] && { ktap_pass "luaebpf: $title"; return; }
	comment "$got"
	ktap_fail "luaebpf: $title"
}

ran=$(after lunatik run --dev="$LUAEBPF_DEV" "$SCRIPT")
id=$(luaebpf_attached)
id=${id:-missing} # no row passes on a device the run left with no program
linked=$(after lua5.5 "$LUAEBPF_SRC/device.host.lua" link "$ROOT/$DOTTED" "$LUAEBPF_PEER" "$ROOT/$PLAIN")
detached=$(after lua5.5 "$LUAEBPF_SRC/device.host.lua" detach "$ROOT/$DOTTED"; after rm "$ROOT/$DOTTED")
stopped=$(after lunatik stop "$SCRIPT")

row "a run on a device whose name holds a dot pins its link with the dot spelled %" "$ran" \
	"exit 0" "$DOTTED" "$LUAEBPF_DEV $id" "$LUAEBPF_PEER "
row "a second device takes the program the dotted device's pin holds" "$linked" \
	"exit 0" "$DOTTED" "$PLAIN" "$LUAEBPF_DEV $id" "$LUAEBPF_PEER $id"
row "a detach through the dotted device's pin leaves the second device its program" "$detached" \
	"exit 0" "$DOTTED" "$PLAIN" "$LUAEBPF_DEV " "$LUAEBPF_PEER $id" \
	"exit 0" "$PLAIN" "$LUAEBPF_DEV " "$LUAEBPF_PEER $id"
row "a stop after that detach leaves no pin and no program" "$stopped" \
	"exit 0" "$LUAEBPF_DEV " "$LUAEBPF_PEER "

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

