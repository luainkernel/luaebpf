#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests skb:vlan(nil), which takes out the VLAN tag a TC program's skb carries through
# bpf_skb_vlan_pop.
#   - an argument that is not nil, a number, what skb:vlan() answered and two nils, is refused with
#     its message and line
#   - over kernel scripts whose linux.bpf lacks func.skb_vlan_pop, a program that takes a tag out is
#     refused naming it, and mark.bpf.lua, a TC program that takes none, compiles
#   - BPF_PROG_TEST_RUN: untagcheck.bpf.lua, which drops where the step answers false, passes a frame
#     with no tag and drops one of 14 bytes whose EtherType is 0x8100, since the kernel cannot read the
#     18 a tag takes (skb_ensure_writable)
#   - untag.bpf.lua is attached by `luaebpf run --dev` at the tcx ingress of a bridge's port, a veth
#     whose peer sits in a network namespace, from where socat sends five frames: with no tag, with one
#     and two of ID 0, and two of which the second has ID 10, which the program takes one tag out of,
#     and then the same frame, which it takes two out of. A capture past the bridge shows the tags that
#     are left, since one on the port sees the frame before tcx (ptype_all runs before
#     sch_handle_ingress, net/core/dev.c), and every frame crosses with all of its tags with no program.
#     The program reads the EtherType through a packet proxy taken before the step, and skb:vlan()
#     after it, into maps the case reads
# The compiles read the kernel scripts luaebpf installs: the linux.bpf of an installed Lunatik may lack
# skb_vlan_pop. The device rows skip without socat or tcpdump, on a kernel whose configuration lacks a
# bridge or tcx, and where luaebpf's loader names a libbpf older than tcx.
#
# Usage: sudo bash tests/untag.sh

BRIDGE="tests_luaebpfbr"
NETNS="lunatik_luaebpfuntag"
OUT="tests_luaebpf2"     # the port of the bridge the frames leave by
CAPTURE="tests_luaebpf3" # its peer, in the namespace
SOURCE="00:11:22:33:44:55"
ETHERTYPE=88b5
ADDRESSES=ffffffffffff001122334455 # of a frame BPF_PROG_TEST_RUN runs over
NOTCX="tcx needs libbpf 1.3.0"     # lualoader_open, src/loader.c
OPTIONS="CONFIG_BRIDGE CONFIG_NET_XGRESS"
ONE="one step hands on a frame of two tags as the frame with the second alone"
AGAIN="a second step leaves it with none, and a frame with no tag as it was"
READS="the program reads the frame as it stands after the step"

# <frame> <tags sent, - for none> <1 where the program takes two tags out, 0 where one> <tags left, - for none>
# <the ID skb:vlan() reads afterwards, ff, NONE in untag.bpf.lua, where no tag is left>
ROWS="1 - 0 - ff
2 81000000 0 - ff
3 8100000081000000 0 81000000 00
4 810000008100000a 0 8100000a 0a
5 810000008100000a 1 - ff"

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

# common.sh's cleanup, which removes the run's root and deletes the port, and the namespace, the
# bridge and the second pair the case adds
teardown() {
	cleanup
	ip netns del "$NETNS" 2>/dev/null
	ip link del "$OUT" 2>/dev/null
	ip link del "$BRIDGE" 2>/dev/null
	return 0
}

# bytes <hex>: the bytes the hex spells
bytes() {
	printf "$(sed 's/../\\x&/g' <<< "$1")"
}

# frame <number> <two steps> <tags>: a frame in hex, as tcpdump -xx prints it
frame() {
	printf '02000000%02x%02x001122334455%s%s%092d' "$2" "$1" "${3#-}" "$ETHERTYPE" 0
}

# whether tcpdump listens, and whether it captured <n> frames
listening() { grep -q "listening on" "$LUAEBPF_WORK/capture.err"; }
captured() { [ "$(grep -c "^[^[:space:]]" "$LUAEBPF_WORK/capture.txt")" -ge "$1" ]; }

# crossed: sends every frame of ROWS and prints each frame that crossed the bridge, a line in hex each
crossed() {
	local n sent twice rest pid count
	count=$(wc -l <<< "$ROWS")
	: > "$LUAEBPF_WORK/capture.err"
	ip netns exec "$NETNS" timeout 10 tcpdump -i "$CAPTURE" -n -t -l -xx --immediate-mode -c "$count" \
		"ether src $SOURCE" > "$LUAEBPF_WORK/capture.txt" 2> "$LUAEBPF_WORK/capture.err" &
	pid=$!
	awaited listening
	while read -r n sent twice rest; do
		bytes "$(frame "$n" "$twice" "$sent")" | ip netns exec "$NETNS" socat -u - "INTERFACE:$LUAEBPF_PEER"
	done <<< "$ROWS"
	TRIES=20 awaited captured "$count"
	kill "$pid" 2>/dev/null
	wait "$pid"
	awk '/^[^ \t]/ {if (hex != "") print hex; hex = ""; next}
		{for (i = 2; i <= NF; i++) hex = hex $i}
		END {if (hex != "") print hex}' "$LUAEBPF_WORK/capture.txt"
}

# word <map> <frame>: the bytes the map holds under the frame's number
word() {
	bpftool map lookup pinned "$LUAEBPF_ROOT/$1" key hex "0$2" 2>/dev/null | luaebpf_value | tr -d ' '
}

# handed <frame>...: where one of these frames did not cross with all its tags with no program, or with
# the tags its row leaves with the program
handed() {
	local n sent twice left rest
	while read -r n sent twice left rest; do
		[[ " $* " == *" $n "* ]] || continue
		grep -qxF "$(frame "$n" "$twice" "$sent")" <<< "$bare" || echo "frame $n did not cross as sent with no program"
		grep -qxF "$(frame "$n" "$twice" "$left")" <<< "$judged" ||
			echo "frame $n did not cross with the tags '$left': $(grep "^$(frame "$n" "$twice" - | cut -c1-12)" <<< "$judged")"
	done <<< "$ROWS"
}

# where the program read another EtherType or another ID after its step than the frame then had
reread() {
	local n sent twice left id got
	while read -r n sent twice left id; do
		got=$(awk -v n="$n" '$1 == n {print $2, $3}' <<< "$reads")
		[ "$got" = "$ETHERTYPE $id" ] || echo "frame $n: the program read '$got', not '$ETHERTYPE $id'"
	done <<< "$ROWS"
}

# compiles <name> [<option>...]: what the compile of the program file said where it failed
compiles() {
	local output
	output=$(luaebpf_written "$@" 2>&1) || echo "$output"
}

# verdict <hex>: what untagcheck returns over the frame
verdict() {
	bytes "$1" > "$LUAEBPF_WORK/frame.bin"
	luaebpf_returned pinned "$LUAEBPF_PINS/untagcheck" data_in "$LUAEBPF_WORK/frame.bin"
}

# owed <verdicts> <expected>: what the runs returned where it is not what they owe
owed() {
	[ "$1" = "$2" ] || echo "the runs returned '$1', not '$2'"
}

trap teardown EXIT
teardown

luaebpf_start 9
SCRIPTS="$(luaebpf_installed luaebpf.proto)/standalone/scripts"

# row <name> <body>: a program of that body, its line 4, is refused at the line with the message
row() {
	local name="$1" body="$2"
	{
		echo 'local tc     = require("bpf.tc")'
		echo 'local action = require("linux.tc").action'
		echo 'return tc.program(function(skb)'
		echo "$body"
		echo $'\treturn action.OK\nend, {default = action.OK})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$name.bpf.lua:4: 'vlan' takes nil alone: writing it is not compiled yet" \
		--scripts="$SCRIPTS"
}

row vlannumber $'\tskb:vlan(10)'
row vlananswer $'\tskb:vlan((skb:vlan()))'
row vlantwonils $'\tskb:vlan(nil, nil)'

older="$LUAEBPF_WORK/older"
cp -r "$SCRIPTS" "$older" && sed -i '/^bpf\.func\["skb_vlan_pop"\]/d' "$older/linux/bpf.lua" ||
	fail "luaebpf: $SCRIPTS could not be copied"
cp "$LUAEBPF_SRC/untag.bpf.lua" "$LUAEBPF_SRC/mark.bpf.lua" "$LUAEBPF_SRC/untagcheck.bpf.lua" "$LUAEBPF_WORK/"
luaebpf_refused untag \
	"$older/linux/bpf.lua carries no 'func.skb_vlan_pop': the kernel scripts under $older predate the compiler" \
	--scripts="$older"
luaebpf_case "a program that takes no tag out compiles over kernel scripts that lack the helper" \
	compiles mark --scripts="$older"

output=$(luaebpf_written untagcheck --scripts="$SCRIPTS" 2>&1) ||
	{ comment "$output"; fail "luaebpf: untagcheck.bpf.lua did not compile"; }
output=$(luaebpf_loadall untagcheck) || { comment "$output"; fail "luaebpf: untagcheck.bpf.lua did not verify"; }
returned="$(verdict "$ADDRESSES$ETHERTYPE$(printf '%092d' 0)") $(verdict "${ADDRESSES}8100")"
rm -rf "$LUAEBPF_PINS"
# TC_ACT_OK where the step is on no tag, TC_ACT_SHOT where it is refused
luaebpf_case "a step the kernel refuses answers false and the program goes on" owed "$returned" "0 2"

# unrun <reason>: the device rows, skipped
unrun() {
	ktap_skip "luaebpf: $ONE ($1)"
	ktap_skip "luaebpf: $AGAIN ($1)"
	ktap_skip "luaebpf: $READS ($1)"
}

# runs the program on the port and reads what crossed with no program, and then with it
deploy() {
	ip netns add "$NETNS"
	ip link add "$BRIDGE" type bridge || fail "luaebpf: the case could not create a bridge"
	luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"
	ip link add "$OUT" type veth peer name "$CAPTURE" || fail "luaebpf: the case could not create $OUT"
	ip link set "$LUAEBPF_PEER" netns "$NETNS"
	ip link set "$CAPTURE" netns "$NETNS"
	ip netns exec "$NETNS" ip link set "$LUAEBPF_PEER" up
	ip netns exec "$NETNS" ip link set "$CAPTURE" up
	local port
	for port in "$LUAEBPF_DEV" "$OUT"; do
		ip link set "$port" master "$BRIDGE" up
	done
	ip link set "$BRIDGE" up
	for port in "$LUAEBPF_DEV" "$OUT"; do
		awaited grep -qx 3 "/sys/class/net/$port/brport/state" || fail "luaebpf: $port does not forward"
	done

	output=$(luaebpf_written untag --scripts="$SCRIPTS" 2>&1) ||
		{ comment "$output"; fail "luaebpf: untag.bpf.lua did not compile"; }
	bare=$(crossed)
	output=$(luaebpf_run untag)
	status=$?
	judged=$(crossed)
	reads=$(while read -r n rest; do
		echo "$n $(word kinds "$n") $(word left "$n")"
	done <<< "$ROWS")
	luaebpf stop "$LUAEBPF_ROOT" > /dev/null 2>&1
}

reason=
for tool in socat tcpdump; do
	command -v "$tool" > /dev/null || reason="$tool is not installed"
done
option=$(lacking $OPTIONS) && reason="the kernel lacks $option"
[ -n "$reason" ] || deploy
teardown
grep -qF "$NOTCX" <<< "$output" && reason="$NOTCX"

if [ -n "$reason" ]; then
	unrun "$reason"
elif [ "$status" -ne 0 ]; then
	comment "$output"
	ktap_fail "luaebpf: $ONE: the run exited $status"
	ktap_fail "luaebpf: $AGAIN: the run exited $status"
	ktap_fail "luaebpf: $READS: the run exited $status"
else
	luaebpf_case "$ONE" handed 3 4
	luaebpf_case "$AGAIN" handed 1 2 5
	luaebpf_case "$READS" reread
fi

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

