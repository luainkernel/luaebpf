#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests a map whose key spec is a struct codec, which a compiled function keys with a table it
# builds, giving the codec's fields by name.
#   - a hash keyed by the IPv4 five-tuple as a C struct lays it out, padding after the protocol,
#     and an LRU hash keyed by the IPv6 one in 37 bytes, each field read from a TCP frame, the
#     addresses by the data object's reads and the ports through a view: the case seeds each map
#     with `bpftool map update` under the bytes the kernel's bpf.map packs for the frame's tuple
#     with the same codec, and each program finds that entry on that frame and misses it on a frame
#     that differs in one field, a frame per field. A field at a wrong offset or width, a byte order
#     swapped where the layout marks none or kept where it marks one, and padding left to what the
#     stack held, each key bytes no writer packed; the IPv4 program first packs a key of all ones in
#     the same bytes below its frame, which the tuple's padding reads back unless zeroed. The IPv4
#     key gets its ports and its protocol by assignment after its constructor, and the IPv6 one gets
#     every field in the constructor that indexes the map
#   - a prefix key, a four-byte length then the eight-byte halves of an address at offsets four
#     and twelve, verifies, which the verifier refuses of a store to the stack not aligned to its
#     width, and finds and misses as the tuples do
#   - an update and a delete the program makes, under each tuple, are what the shell then reads
#     under the bytes bpf.map packs
#   - a field the program computes past an unsigned byte, and one past a signed byte, return
#     XDP_ABORTED, where bpf.map raises in string.pack, and leave the map empty; one run of each
#     logs string.pack's "unsigned overflow" or "integer overflow" at its line, once, and counts
#     one stop at that line's place and none at another
#   - a field the codec lacks, a bitfield of a layout among them, which codec:pack leaves as padding,
#     one the key is not given, on every path or on one, one a constant
#     gives that its width does not hold, unsigned or signed, one given by index or by a computed
#     name, a positional constructor, an integer key, by a constant, by a register and by a name,
#     a key a scalar map is given, a value a field is given that is not a number, a copy of the
#     table into another local, one moved back into the constructor's local, and one kept across a
#     loop's iteration, which would share the words the next table's fields wait in, are refused
#     with their lines; so is every other use of
#     the table, a field read, an index, '#', an argument, a return and a store as a map's value,
#     and a key whose bytes take the function past the stack eBPF allows; and a declaration of an
#     array keyed by a codec, of a codec key with a field no eBPF load covers and of a key spec
#     that is neither a format nor a codec
#
# Usage: sudo bash tests/structkey.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/lunatik/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 38

UNSIGNED="unsigned overflow" # string.pack, lua/lstrlib.c
SIGNED="integer overflow"
ABORTED=0                     # XDP_ABORTED
# a layout whose ihl and version are bitfields
HEADER='struct(require("bpf.vmlinux").layout("iphdr"))'
SMALL='struct{size = 1, fields = {{name = "s", offset = 0, size = 1, signed = true}}}'
# 480 bytes, the field at their end
BIG='struct{size = 480, fields = {{name = "f", offset = 472, size = 8, signed = true}}}'
WORD='struct{size = 4, fields = {{name = "a", offset = 0, size = 4, signed = false}}}'
ODD='struct{size = 3, fields = {{name = "a", offset = 0, size = 3, signed = false}}}'
ROWS=

# each lookup of a case against the value its row owes, or what it kept instead
lookups() {
	local kind group name context value got
	while IFS=$'\t' read -r kind group name context value; do
		[ "$kind" = expect ] && [ "$group" = "$1" ] || continue
		got=$(luaebpf_keeps "$name" "$context")
		[ "$got" = "$value" ] || echo "$name on $context kept '$got', not '$value'"
	done < "$ROWS"
}

# each write of a kind, run on its frame, against what the shell then reads under the key's bytes
writes() {
	local kind what name context target key value got
	while IFS=$'\t' read -r kind what name context target key value; do
		[ "$kind" = wrote ] && [ "$what" = "$1" ] || continue
		luaebpf_verdict "$name" "$context" > /dev/null
		got=$(luaebpf_lookup "$target" "$key")
		[ "$got" = "$value" ] || echo "$name: $target holds '$got' under the key, not '$value'"
	done < "$ROWS"
}

# check <title> <output>: the case passes where the check printed nothing
check() {
	[ -z "$2" ] || { comment "$2"; ktap_fail "luaebpf: $1"; return; }
	ktap_pass "luaebpf: $1"
}

# a field past its width stops the program before the update, which leaves the map empty
stops() {
	local name
	for name in wide signed; do
		[ "$(luaebpf_verdict "$name" tcp4)" = "$ABORTED" ] || echo "$name did not return XDP_ABORTED"
	done
	bpftool map dump pinned "$LUAEBPF_MAPS/narrows" | grep -q '^Found 0 elements' \
		|| echo "narrows holds what a stopped update wrote"
}

output=$(luaebpf_compile structkey) || { comment "$output"; fail "luaebpf: structkey.bpf.lua did not compile"; }
ROWS="$LUAEBPF_WORK/rows.txt"

output=$(luaebpf_loadall structkey) || { comment "$output"; fail "luaebpf: the struct keys did not verify"; }
ktap_pass "luaebpf: every program keyed by a struct verifies, a field not aligned to its width among them"

while IFS=$'\t' read -r kind name key value; do
	[ "$kind" = seed ] || continue
	bpftool map update pinned "$LUAEBPF_MAPS/$name" key $key value $value \
		|| fail "luaebpf: the shell could not seed $name"
done < "$ROWS"

check "an IPv4 five-tuple key finds the entry bpf.map packed, and misses a tuple differing in one field" \
	"$(lookups ipv4)"
check "an IPv6 five-tuple key finds the entry bpf.map packed, and misses a tuple differing in one field" \
	"$(lookups ipv6)"
check "a prefix key with fields not aligned to their width finds its entry and misses another" \
	"$(lookups prefix)"
check "an update under a struct key is what the shell reads under the bytes bpf.map packs" "$(writes update)"
check "a delete under a struct key removes the entry the shell reads under the bytes bpf.map packs" \
	"$(writes delete)"
check "a key field past its width and sign stops the program before the update" "$(stops)"
luaebpf_logcase "a key field past its width and sign logs string.pack's error at its line" \
	luaebpf_logs wide "$(luaebpf_logline structkey "u = packet:getbyte(PROTO4) + BYTESPAN" "$UNSIGNED")" tcp4
luaebpf_logcase "a signed key field past its width logs string.pack's error at its line" \
	luaebpf_logs signed "$(luaebpf_logline structkey "s = packet:getbyte(PROTO4) + SIGNSPAN" "$SIGNED")" tcp4
rm -rf "$LUAEBPF_PINS"

# every row is one program file declaring a map keyed by a struct, so only the body differs; the
# body's first line is line 11
row() {
	local name="$1" line="$2" message="$3" body="$4" preamble="${5:-}"
	{
		echo 'local map = require("bpf.map")'
		echo 'local struct = require("struct")'
		echo 'local xdp = require("bpf.xdp")'
		echo 'local action = require("linux.xdp").action'
		echo 'local codec = struct{size = 8, fields = {{name = "a", offset = 0, size = 4, signed = false},' \
			'{name = "b", offset = 4, size = 1, signed = false}}}'
		echo 'local keyed = map.hash("keyed", {key = codec, value = "I4", entries = 8})'
		echo 'local plain = map.hash("plain", {key = "I4", value = "I4", entries = 8})'
		echo 'local function pass(value) return value end'
		echo "$preamble"
		echo 'return xdp.program(function(ctx)'
		echo "$body"
		echo 'end, {default = action.PASS})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$name.bpf.lua:$line: $message"
}

row nofield 11 "a map key has no field 'c'" $'\tlocal value = keyed[{a = 1, b = 2, c = 3}]\n\treturn 0'
row bitfield 11 "a map key has no field 'ihl'" $'\tlocal value = headers[{ihl = 5}]\n\treturn 0' \
	"local headers = map.hash(\"headers\", {key = $HEADER, value = \"I4\", entries = 8})"
row lacks 11 "the map key lacks field 'b'" $'\tlocal value = keyed[{a = 1}]\n\treturn 0'
row lackspath 13 "the map key lacks field 'b'" \
	$'\tlocal key = {a = 1}\n\tif ctx:queue() == 0 then key.b = 1 end\n\tkeyed[key] = 1\n\treturn 0'
row unsigned 11 "the map key field 'b' 256 does not fit 'I1'" $'\tlocal value = keyed[{a = 1, b = 256}]\n\treturn 0'
row negative 11 "the map key field 'a' -1 does not fit 'I4'" $'\tkeyed[{a = -1, b = 0}] = nil\n\treturn 0'
row signedfield 11 "the map key field 's' 128 does not fit 'i1'" $'\tlocal value = small[{s = 128}]\n\treturn 0' \
	"local small = map.hash(\"small\", {key = $SMALL, value = \"I4\", entries = 8})"
row computed 13 "a map key is given its fields by name" \
	$'\tlocal name, key = "a", {b = 1}\n\tif ctx:queue() == 0 then name = "b" end\n\tkey[name] = 1\n\treturn 0'
row byindex 12 "a map key is given its fields by name" $'\tlocal key = {b = 1}\n\tkey[1] = 1\n\treturn 0'
row positional 11 "a table constructor cannot run in the kernel; build it in the file body" \
	$'\tlocal key = {1, 2}\n\treturn 0'
row integer 11 "the map 'keyed' is keyed by a struct; its key is a table of its fields" \
	$'\tlocal value = keyed[1]\n\treturn 0'
row integerreg 12 "the map 'keyed' is keyed by a struct; its key is a table of its fields" \
	$'\tlocal queue = ctx:queue()\n\tkeyed[queue] = 1\n\treturn 0'
row byname 11 "the map 'keyed' is keyed by a struct; its key is a table of its fields" \
	$'\tlocal value = keyed.a\n\treturn 0'
row scalarmap 11 "a map key is a number here" $'\tlocal value = plain[{a = 1}]\n\treturn 0'
row notnumber 11 "a map key field is a number here" $'\tlocal key = {a = true}\n\treturn 0'
row copy 12 "a map key cannot be copied in a compiled function" \
	$'\tlocal key = {a = 1, b = 2}\n\tlocal copy = key\n\tlocal value = keyed[copy]\n\treturn 0'
row loopcopy 15 "a map key cannot be copied in a compiled function" \
	$'\tlocal prev = {a = 0, b = 1}\n\tfor i = 1, 2 do\n\t\tlocal key = {a = i, b = 1}\n'\
$'\t\tkeyed[prev] = 1\n\t\tprev = key\n\tend\n\treturn 0'
row movedback 14 "a map key cannot be copied in a compiled function" \
	$'\tlocal key = {a = 1, b = 1}\n\tlocal copy = key\n\tkey.b = ctx:queue()\n'\
$'\tkey = copy\n\tkeyed[key] = 1\n\treturn 0'
row fieldread 12 "'a map key' is read from a value the compiler cannot resolve" \
	$'\tlocal key = {a = 1}\n\treturn key.a'
row indexread 12 "'a map key' is read from a value the compiler cannot resolve" \
	$'\tlocal key = {a = 1}\n\treturn key[1]'
row indexreg 13 "'a map key' is indexed by a value the compiler cannot resolve" \
	$'\tlocal key = {a = 1}\n\tlocal queue = ctx:queue()\n\treturn key[queue]'
row length 12 "'#' cannot be applied in a compiled function" $'\tlocal key = {a = 1}\n\treturn #key'
row argument 12 "argument #1 is a map key, and a compiled call passes numbers and packets" \
	$'\tlocal key = {a = 1}\n\tlocal value = pass(key)\n\treturn value'
row returned 12 "a map key has no value in the kernel here" $'\tlocal key = {a = 1}\n\treturn key'
row stored 12 "a map value is a number here" $'\tlocal key = {a = 1}\n\tplain[1] = key\n\treturn 0'
# a key of 480 bytes below the frame's four reserved words and the word its field waits in
row stack 11 "the function needs 520 bytes of stack, over the 512 eBPF allows" $'\tbig[{f = 1}] = nil\n\treturn 0' \
	"local big = map.hash(\"big\", {key = $BIG, value = \"I4\", entries = 8})"

# a declaration the object cannot carry, at the line of the constructor
declared() {
	local name="$1" message="$2" declaration="$3"
	{
		echo 'local map = require("bpf.map")'
		echo 'local struct = require("struct")'
		echo 'local xdp = require("bpf.xdp")'
		echo 'local action = require("linux.xdp").action'
		echo "$declaration"
		echo 'return xdp.program(function(_) return 0 end, {default = action.PASS})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$name.bpf.lua:5: $message"
}

declared arraykey "an array map is keyed by an integer, not a struct codec" \
	"local hits = map.array(\"hits\", {key = $WORD, value = \"I4\", entries = 4})"
declared narrowkey "a map reads 1, 2, 4 or 8 bytes at a time, not 3" \
	"local odd = map.hash(\"odd\", {key = $ODD, value = \"I4\", entries = 4})"
declared tablekey "a map key spec packs one value or is a struct codec" \
	'local bare = map.hash("bare", {key = {}, value = "I4", entries = 4})'

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

