#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests skb:vlan(), the ID of the tag the kernel took out of a frame before a TC program at a port's
# ingress runs. BPF_PROG_TEST_RUN builds no tagged skb, so the frames are a device's: the program is
# attached by `luaebpf run --dev` at the tcx ingress of a veth whose peer sits in a network namespace,
# from where socat sends each frame, as it is and then with an 802.1Q tag in its bytes. A frame names
# in its payload the ID its tag is given, and a rule of an nft netdev table at the port's ingress,
# which __netif_receive_skb_core runs after tcx, counts the frames that pass. That function takes the
# tag out with skb_vlan_untag before sch_handle_ingress, a TC program reads vlan_present and vlan_tci
# (bpf_skb_is_valid_access), and bpf_convert_ctx_access rewrites them into loads of skb->vlan_all and
# skb->vlan_tci, those skb_vlan_tag_present and skb_vlan_tag_get_id read (net/core/dev.c,
# net/core/filter.c, include/linux/if_vlan.h, read at 6.6, 6.8, 6.12, 6.18 and 7.0).
#   - vlan.bpf.lua drops the frame without the tag and passes the one with it, which it does only
#     where skb:vlan() is the ID the frame names and the EtherType at offset 12 is the frame's own: a
#     tag left in the bytes puts 0x8100 there. With no program at the port both pass
#   - so with a tag of ID 0, which skb:vlan() answers as 0 where the frame without it answers nil
#   - and with a tag of every bit set, whose ID is 4095 without the priority and the DEI above it
#   - the function of vlanreader.lua, compiled into vlantwin.bpf.lua and run by the tc callback of
#     vlantwin.lua over the same skb, reads the same of each of those frames: the program hands the
#     runtime what it read, and the callback passes the frame only where it read that too; skipped
#     where Lunatik is not installed or the kernel publishes no BTF for luatc
# Skips without nft or socat, on a kernel whose configuration lacks nftables' netdev family or tcx,
# and where luaebpf's loader names a libbpf older than tcx.
#
# Usage: sudo bash tests/vlan.sh

NETNS="lunatik_luaebpfvlan"
TABLE="lunatik_luaebpf"
ETHERTYPE=88b5 # EXPERIMENTAL in vlan.bpf.lua
TAGS="10:000a 0:0000 4095:ffff" # the ID a frame names and the tag control information that carries it
SCRIPT=tests_luaebpf/vlantwin
NOTCX="tcx needs libbpf 1.3.0" # lualoader_open, src/loader.c
OPTIONS="CONFIG_NF_TABLES_NETDEV CONFIG_NET_XGRESS"
TWIN="luaebpf: the interpreter reads the same tag of the same skb"

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

LUAEBPF_RUNS="vlantwin"

# common.sh's cleanup, and the table and the namespace the case adds
teardown() {
	cleanup
	nft delete table netdev "$TABLE" 2>/dev/null
	ip netns del "$NETNS" 2>/dev/null
	return 0
}

# whether the rule counted a frame
counted() {
	nft list counter netdev "$TABLE" passed | grep -q "packets 1 "
}

# frame <id> [<tci>]: the bytes of a frame that names the ID, in hex, with the tag where one is given
frame() {
	printf '%s%s%s%04x%092d' ffffffffffff001122334455 "${2:+8100$2}" "$ETHERTYPE" "$1" 0
}

# ingress <id> [<tci>]: sends the frame to the port and prints whether it passes the port's ingress
ingress() {
	nft reset counter netdev "$TABLE" passed > /dev/null
	printf "$(frame "$@" | sed 's/../\\x&/g')" | ip netns exec "$NETNS" socat -u - "INTERFACE:$LUAEBPF_PEER"
	TRIES=5 awaited counted && echo passed || echo dropped
}

# ingresses: a line per tag of TAGS, whether the frame passes as it is and whether it does with the tag
ingresses() {
	local tag
	for tag in $TAGS; do
		echo "$tag $(ingress "${tag%:*}") $(ingress "${tag%:*}" "${tag#*:}")"
	done
}

# deployed <name>: attaches the program file's object to the port and sends it every frame, the
# answers in `crossed`, and undoes the run
deployed() {
	local status
	output=$(luaebpf_run "$1")
	status=$?
	crossed=$(ingresses)
	luaebpf stop "$LUAEBPF_ROOT" > /dev/null 2>&1
	return "$status"
}

# told <title> <tag>: the case passes where the frame crosses the port with the program's verdicts,
# dropped as it is and passed with the tag, and both ways with no program there
told() {
	local title="luaebpf: $1" tag="$2"
	if ! grep -qx "$tag passed passed" <<< "$bare"; then
		comment "$bare"
		ktap_fail "$title: a frame does not cross the port with no program there"
	elif ! grep -qx "$tag dropped passed" <<< "$judged"; then
		comment "$judged"
		ktap_fail "$title: the frame is not dropped as it is and passed with its tag"
	else
		ktap_pass "$title"
	fi
}

trap teardown EXIT
teardown

luaebpf_start 4

for tool in nft socat; do
	command -v "$tool" > /dev/null || skip_script "luaebpf: $tool is not installed"
done
option=$(lacking $OPTIONS) && skip_script "luaebpf: the kernel lacks $option"
output=$(luaebpf_compile vlan) || { comment "$output"; fail "luaebpf: vlan.bpf.lua did not compile"; }

ip netns add "$NETNS"
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"
ip link set "$LUAEBPF_PEER" netns "$NETNS"
ip netns exec "$NETNS" ip link set "$LUAEBPF_PEER" up
{ nft add table netdev "$TABLE" && nft add counter netdev "$TABLE" passed &&
	nft add chain netdev "$TABLE" ingress "{ type filter hook ingress device $LUAEBPF_DEV priority 0 ; }" &&
	nft add rule netdev "$TABLE" ingress meta protocol "0x$ETHERTYPE" counter name passed; } ||
	fail "luaebpf: the case could not add its nft rule"

bare=$(ingresses)
deployed vlan
status=$?
judged=$crossed
grep -qF "$NOTCX" <<< "$output" && skip_script "luaebpf: $NOTCX"
[ "$status" -eq 0 ] || { comment "$output"; fail "luaebpf: vlan.bpf.lua did not deploy"; }

reason=$(luaebpf_kfunc luatc)
if [ -z "$reason" ]; then
	output=$(luaebpf_compile vlantwin) || { comment "$output"; fail "luaebpf: vlantwin.bpf.lua did not compile"; }
	luaebpf_started "$SCRIPT" --context=softirq
	deployed vlantwin
	status=$?
fi
teardown

told "a frame whose tag the kernel took out is told from the same frame without it" 10:000a
told "a tag of ID 0 is a tag, whose ID is 0 and not nil" 0:0000
told "a tag's ID is read without its priority and its DEI" 4095:ffff

if [ -n "$reason" ]; then
	ktap_skip "$TWIN ($reason)"
elif [ "$status" -ne 0 ]; then
	comment "$output"
	ktap_fail "$TWIN: vlantwin.bpf.lua did not deploy"
elif [ "$(grep -c " passed passed$" <<< "$crossed")" -ne "$(wc -w <<< "$TAGS")" ]; then
	comment "$crossed"
	ktap_fail "$TWIN: the callback read another tag of a frame it dropped"
else
	ktap_pass "$TWIN"
fi

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

