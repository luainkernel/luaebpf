#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests a method or a field named past the function's 256th constant, or by a name longer than 40
# bytes, which Lua writes as GETTABLE with the name in a register, after the MOVE of the receiver for a
# method (luaK_self and luaK_indexed, lua/lcode.c).
#   - each row's function opens with 300 statements `n = n + <constant>`, each constant past what an
#     instruction holds, so every name after them is past the 256th constant
#   - ctx:packet(), p:getbyte(0), ethhdr:view(p, 0) and its h_proto, read there, verify and give the
#     verdict their reads decide over the 14 bytes of the packet; a field of a struct map value read
#     there verifies, a call into a runtime there compiles, and a field given there to the table that
#     keys a map of struct keys is the one named, so the update under it verifies
#   - a name the receiver lacks is refused by the message the short form gives: a method of the packet
#     and of a runtime, a codec's method, a field of a view and the context's packet bound, and a
#     method named by more than 40 bytes
#   - a method read by index, k = "getbyte"; s = p; m = p[k] on three locals, is refused where it is
#     called on another value, with no argument, from the variable it sits in, and compared, and so is a
#     runtime's run where it is called from that variable, on another runtime or on a number, read off a
#     runtime with no name, and compared; a codec's view and a queue's push are refused on another codec
#     and on another queue, by a message that names the one each was read off
#   - a write by name, which Lua writes as SETTABLE there (luaK_indexed), is refused by the message the
#     short form gives: a field of the context, its packet bound, a field of a struct map value and a
#     global
#
# Usage: sudo bash tests/far.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 24

PAD=300
HEADER=11 # the lines written writes before the pad, where a row passes no declaration

# the program file of a row: what the file declares, its function named after the row, the pad, then
# the body
written() {
	local name="$1" body="$2" declared="${3:-}" i
	{
		echo 'local xdp     = require("bpf.xdp")'
		echo 'local struct  = require("crater.struct")'
		echo 'local vmlinux = require("bpf.vmlinux")'
		echo 'local lunatik = require("lunatik")'
		echo 'local action  = require("linux.xdp").action'
		echo 'local ethhdr  = struct(vmlinux.layout("ethhdr"))'
		echo 'local limits  = lunatik.runtime("limits")'
		[ -n "$declared" ] && echo "$declared"
		echo "local function $name(ctx)"
		echo '	local p = ctx:packet()'
		echo '	local n = 0'
		echo '	local m, s, k'
		for i in $(seq $PAD); do
			echo "	n = n + $((100000 + i))"
		done
		echo "$body"
		echo '	return action.PASS'
		echo 'end'
		echo "return xdp.program($name, {default = action.PASS})"
	} > "$LUAEBPF_WORK/$name.bpf.lua"
}

# row <name> <line of the body> <message> <body> [<declaration>]: the row's program file, one line
# longer where the row declares something, is refused at that line
row() {
	local name="$1" line=$((HEADER + PAD + $2${5:+ + 1})) message="$3" body="$4" output
	written "$name" "$body" "${5:-}"
	output=$(luaebpf_refuses "$name" "$name.bpf.lua:$line: $message")
	if [ $? -ne 0 ]; then
		comment "$output"
		ktap_fail "luaebpf: $name"
	else
		ktap_pass "luaebpf: $name is refused with its message and line"
	fi
}

# the packet's first byte is 0xff and its type 0x0800, so the reads past the pad drop it
written far $'\tlocal eth = ethhdr:view(p, 0)\n\tif p:getbyte(0) == 255 and eth.h_proto == 0x0800 then return action.DROP end'
output=$(luaebpf_written far) || { comment "$output"; fail "luaebpf: far.bpf.lua did not compile"; }
output=$(luaebpf_loadall far) || { comment "$output"; fail "luaebpf: far.bpf.lua did not verify"; }
ktap_pass "luaebpf: a method and a field named past the 256th constant verify"
verdict=$(luaebpf_verdict far)
if [ "$verdict" = 1 ]; then
	ktap_pass "luaebpf: the reads past the 256th constant drop the packet, as below it"
else
	ktap_fail "luaebpf: the reads past the 256th constant answered '$verdict', not 1"
fi

# a field of a struct map value past the pad verifies, and a call into a runtime there compiles
HEADERS='local headers = require("bpf.map").hash("headers", {key = "I4", value = ethhdr, entries = 1})'
written mapped $'\tlocal v = headers[1]\n\tif v then n = n + v.h_proto end' "$HEADERS"
written called $'\tlocal v = limits:run(n)\n\tif v then return v end'
if ! output=$(luaebpf_written mapped 2>&1) || ! output=$(luaebpf_loadall mapped); then
	comment "$output"
	ktap_fail "luaebpf: a struct map value's field past the 256th constant did not verify"
elif ! output=$(luaebpf_written called 2>&1) || ! echo "$output" | grep -qF "calls the runtime 'limits'"; then
	comment "$output"
	ktap_fail "luaebpf: a call into a runtime past the 256th constant did not compile"
else
	ktap_pass "luaebpf: a struct map value's field and a call into a runtime past the 256th constant compile"
fi

# a field the write named wrongly is one the codec lacks, which the compile refuses; far's pins go first,
# since both objects pin the map their stops count in
rm -rf "$LUAEBPF_PINS"
written given $'\tlocal key = {}\n\tkey.h_proto = 1\n\tkeyed[key] = 1' \
	'local keyed = require("bpf.map").hash("keyed", {key = ethhdr, value = "I4", entries = 1})'
if ! output=$(luaebpf_written given 2>&1) || ! output=$(luaebpf_loadall given); then
	comment "$output"
	ktap_fail "luaebpf: a struct key's field given past the 256th constant did not verify"
else
	ktap_pass "luaebpf: a struct key's field given past the 256th constant verifies"
fi

row setbyte 1 "the packet has no method 'setbyte'" $'\tp:setbyte(0, 1)'
row runcall 1 "a runtime has no method 'call'; write 'limits:run(...)'" $'\tlocal v = limits:call(1)'
row pack 1 "a codec's 'pack' cannot be called in a compiled function" $'\tlocal v = ethhdr:pack(1)'
row nofield 2 "a view has no field 'missing'" $'\tlocal eth = ethhdr:view(p, 0)\n\tlocal v = eth.missing'
row bound 1 "'data_end' is a packet bound, not a number; '#' on the packet is its length" \
	$'\tlocal v = ctx.data_end'
row longname 1 "the packet has no method 'a_method_named_by_more_than_forty_bytes_of_it'" \
	$'\tlocal v = p:a_method_named_by_more_than_forty_bytes_of_it(0)'
byindex=$'\tk = "getbyte"; s = p; m = p[k]'
row number 2 "'getbyte' takes the packet, not a number" "$byindex"$'\n\tlocal v = m(5, 0)'
row noargs 2 "'getbyte' takes the packet, not an undefined value" $'\tk = "getbyte"; s = p; m = p[k]\n\tm = m()'
row variable 2 "'getbyte' is called through a variable, not where it was read" "$byindex"$'\n\tlocal v = m(s, 0)'
row compared 2 "a method cannot be compared with a number here" \
	"$byindex"$'\n\tif m == 6 then return action.DROP end'
runbyindex=$'\tlocal r = limits\n\tk = "run"; s = r; m = r[k]'
row run 3 "'run' is called through a variable, not where it was read" "$runbyindex"$'\n\tlocal v = m(s, 1)'
row runother 3 "'run' takes the runtime 'limits', not a runtime" "$runbyindex"$'\n\tlocal v = m(words, 1)' \
	'local words = lunatik.runtime("words")'
row rununnamed 3 "'run' takes the runtime, not a number" \
	$'\tlocal r = both[1]\n\tk = "run"; s = r; m = r[k]\n\tlocal v = m(5, 1)' 'local both = {limits}'
row runcompared 3 "a method cannot be compared with a number here" \
	"$runbyindex"$'\n\tif m == 6 then return action.DROP end'
row viewother 3 "'view' takes the codec 'ethhdr', not a codec" \
	$'\tlocal c = ethhdr\n\tk = "view"; s = c; m = c[k]\n\tlocal v = m(iphdr, p, 0)' \
	'local iphdr = struct(vmlinux.layout("iphdr"))'
QUEUE='require("bpf.map").queue'
row pushother 3 "'push' takes the queue 'flows', not a queue" \
	$'\tlocal q = flows\n\tk = "push"; s = q; m = q[k]\n\tlocal v = m(events, 1)' \
	"local flows, events = $QUEUE('flows', {value = 'I4', entries = 1}), $QUEUE('events', {value = 'I4', entries = 1})"
row setmark 1 "the context has no field 'mark'" $'\tctx.mark = 1'
row setbound 1 "'data_end' is a packet bound, not a number; '#' on the packet is its length" $'\tctx.data_end = 1'
row setrecord 2 "a struct map value is read-only in a compiled function" \
	$'\tlocal v = headers[1]\n\tif v then v.h_proto = 1 end' "$HEADERS"
row setglobal 1 "a global cannot be assigned in a compiled function" $'\tcounter = 1'

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

