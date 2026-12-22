#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the queue map a program file declares, `map.queue`, which a compiled function pushes records to
# and a kernel script pops them from. The push takes the helper's number from Lunatik's
# linux.bpf.func.map_push_elem: a Lunatik without it refuses to compile the program file.
#   - a record of a `struct` codec, a field of each width, two signed and one big-endian among them, is
#     queued as the bytes codec:pack writes for the same values, zero over the padding and a bitfield,
#     where the push before it left all ones in the same bytes below the frame
#   - each frame of a known stream pushes one record carrying its number, and a kernel script, in a
#     runtime of its own, opens the queue with the kernel's bpf.map and the same codec and pops every
#     record in the order of the stream, and nil past the last
#   - a stream longer than the queue, with nothing reading: the push answers true for each number the
#     queue takes and false for the rest, the program goes on and counts each drop, the count is the
#     excess, and the queue holds the numbers it took first, in order
#   - a value the program computes past its spec returns XDP_ABORTED, where the kernel's bpf.map raises
#     in string.pack, and queues nothing; one run logs "unsigned overflow" at its line, once, and
#     counts one stop at that line's place and none at another
#   - a known value past its spec, of a scalar and of a field, another number of values than the spec
#     packs, a value that is not a number, a field at an offset its width does not divide, every index
#     and write of a queue, by each opcode that reads or writes a table, a method read off it and never
#     called and a method other than push are refused with their lines; and so is a declaration with a
#     key, in the byte order the kernel's is not, or of a width no eBPF store covers
#
# Usage: sudo bash tests/queue.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/lunatik/tests/lib.sh
source "$DIR/common.sh"

trap cleanup EXIT

LUAEBPF_RUNS="popper"

luaebpf_start 23

ABORTED=0 # XDP_ABORTED
ROWS=

# rows <kind>: the rows of a kind queue.bpf.lua's body wrote, without the kind
rows() {
	awk -F'\t' -v OFS='\t' -v kind="$1" '$1 == kind {sub(/^[^\t]*\t/, ""); print}' "$ROWS"
}

# one record, as the shell pops it, against the bytes the codec packs
packs() {
	local got owed
	luaebpf_verdict numbered frame1 > /dev/null
	got=$(luaebpf_popped events)
	owed=$(rows record)
	[ "$got" = "$owed" ] || echo "the queue holds '$got', and codec:pack writes '$owed'"
}

# the stream pushed whole, then the kernel script, which raises at the first record out of its order
streams() {
	local frame
	for frame in $(rows stream); do
		luaebpf_verdict numbered "$frame" > /dev/null
	done
	lunatik run tests_luaebpf/popper 2>&1
	lunatik stop tests_luaebpf/popper > /dev/null 2>&1
}

# the verdict of each frame, TX for a record queued and PASS for one dropped, the drops counted, and what
# the queue nothing read holds
overruns() {
	local frame owed got
	while IFS=$'\t' read -r frame owed; do
		got=$(luaebpf_verdict counted "$frame")
		[ "$got" = "$owed" ] || echo "$frame returned '$got', not '$owed'"
	done < <(rows overrun)
	got=$(luaebpf_lookup drops "0 0 0 0")
	[ "$got" = "$(rows drops)" ] || echo "the program counted '$got' drops, not '$(rows drops)'"
	while read -r owed; do
		got=$(luaebpf_popped unread)
		[ "$got" = "$owed" ] || echo "the queue holds '$got' where it took '$owed'"
	done < <(rows held; echo absent)
}

stops() {
	[ "$(luaebpf_verdict wide frame1)" = "$ABORTED" ] || echo "wide did not return XDP_ABORTED"
	[ "$(luaebpf_popped wides)" = absent ] || echo "the queue holds what a stopped push packed"
}

output=$(luaebpf_compile queue) || { comment "$output"; fail "luaebpf: queue.bpf.lua did not compile"; }
ROWS="$LUAEBPF_WORK/rows.txt"

output=$(luaebpf_loadall queue) || { comment "$output"; fail "luaebpf: the pushes did not verify"; }
ktap_pass "luaebpf: every program that pushes to a queue verifies"

luaebpf_check "a push queues the bytes codec:pack writes, zero over the padding and a bitfield" "$(packs)"
luaebpf_check "a kernel script pops one record per packet of a stream, in order" "$(streams)"
luaebpf_check "a push to a full queue answers false, and the queue holds the records it took first" "$(overruns)"
luaebpf_check "a value past its spec stops the program before the push" "$(stops)"
luaebpf_logcase "a value past its spec logs string.pack's error at the push's line" \
	luaebpf_logs wide "$(luaebpf_logline queue "wides:push(" "unsigned overflow")" frame1
rm -rf "$LUAEBPF_PINS"

# every row is one program file declaring its queues, so only the function's first line, line 10,
# differs
row() {
	local name="$1" message="$2" body="$3"
	{
		echo 'local map = require("bpf.map")'
		echo 'local struct = require("struct")'
		echo 'local xdp = require("bpf.xdp")'
		echo 'local action = require("linux.xdp").action'
		echo 'local pair = struct{size = 8, fields = {{name = "a", offset = 0, size = 4},' \
			'{name = "b", offset = 4, size = 1}}}'
		echo 'local odd = struct{size = 6, fields = {{name = "a", offset = 0, size = 2},' \
			'{name = "b", offset = 2, size = 4}}}'
		echo 'local seen = map.queue("seen", {value = "I4", entries = 8})'
		echo 'local both = map.queue("both", {value = pair, entries = 8})' \
			'local odds = map.queue("odds", {value = odd, entries = 8})'
		echo 'return xdp.program(function(ctx) local queue, held = ctx:queue(), seen'
		echo "$body"
		echo 'return action.PASS end, {default = action.PASS})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$name.bpf.lua:10: $message"
}

PUSHES="is a queue, which a compiled function only pushes to"

row known "the map value -1 does not fit 'I4'" 'seen:push(-1)'
row knownfield "the map value field 'b' 256 does not fit 'I1'" 'both:push(queue, 256)'
row count "a push to 'both' is called with 1 values, and its spec packs 2" 'both:push(queue)'
row notnumber "a map value is a number here" 'seen:push(true)'
row misaligned "a push stores a field whole, and 2 is not a multiple of its 4 bytes" 'odds:push(1, queue)'
row pop "a queue has no method 'pop' in a compiled function, which only pushes to it" 'local first = seen:pop()'
row uncalled "'seen' $PUSHES" 'local push = seen.push'
row fieldwrite "'seen' $PUSHES" 'seen.x = 1'
row heldfield "'seen' $PUSHES" 'local push = held.push'
row heldwrite "'seen' $PUSHES" 'held.x = 1'
row index "'seen' $PUSHES" 'local first = seen[1]'
row indexwrite "'seen' $PUSHES" 'seen[1] = 1'
row computed "'seen' $PUSHES" 'local first = seen[queue]'
row computedwrite "'seen' $PUSHES" 'seen[queue] = 1'

if [ "$(host_order)" = little ]; then foreign='>'; else foreign='<'; fi
luaebpf_declared keyed "a queue map has no key" \
	'local seen = map.queue("seen", {key = "I4", value = "I4", entries = 8})'
luaebpf_declared foreign "a map is read in the kernel's byte order, not '${foreign}I4'" \
	"local seen = map.queue(\"seen\", {value = \"${foreign}I4\", entries = 8})"
luaebpf_declared narrow "a map reads 1, 2, 4 or 8 bytes at a time, not 3" \
	'local seen = map.queue("seen", {value = "I3", entries = 8})'

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

