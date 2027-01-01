#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the queue map a program file declares, `map.queue`, which a compiled function pushes records to
# and a kernel script pops them from. The push takes the helper's number from Lunatik's
# linux.bpf.func.map_push_elem: a Lunatik without it refuses to compile the program file.
#   - a record of a `struct` codec, a field of each width, two signed and one big-endian among them, is
#     queued as the bytes codec:pack writes for the same values, zero over the padding and a bitfield,
#     where the push before it left all ones in the same bytes below the frame; the record is a local
#     that names its fields in another order than the codec lays them out, the last given by assignment,
#     and the one before it a table built in the call, popped as the bytes its own codec writes
#   - each frame of a known stream pushes one record carrying its number, and a kernel script, in a
#     runtime of its own, opens the queue with the kernel's bpf.map and the same codec and pops every
#     record in the order of the stream, and nil past the last; skipped where Lunatik is not installed
#   - a stream longer than the queue, with nothing reading: the push answers true for each number the
#     queue takes and false for the rest, the program goes on and counts each drop, the count is the
#     excess, and the queue holds the numbers it took first, in order
#   - a value the program computes past its spec, a number or a field of a record, returns XDP_ABORTED,
#     where the kernel's bpf.map raises in string.pack, and queues nothing; one run of the former logs
#     "unsigned overflow" at its line, once, and counts one stop at that line's place and none at another
#   - a known value past its spec, of a scalar and of a field, a push of no value or of two, a value
#     that is not a number, a table given to a scalar spec, a number given to a codec, a record that
#     lacks a field, names one the codec has not or names a bitfield, which pack takes no value for, a
#     field given what is not a number, a copy of a record, one moved back into the local it was built
#     in and one a condition may leave out, a field at an offset its width does not divide, every index
#     and write of a queue, by each opcode that reads or writes a table, a method read off it and never
#     called and a method other than push are refused with their lines; and so is a declaration with a
#     key, in the byte order the kernel's is not, or of a width no eBPF store covers
#
# Usage: sudo bash tests/queue.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

LUAEBPF_RUNS="popper"

luaebpf_start 33

ABORTED=0 # XDP_ABORTED
ROWS=

# rows <kind>: the rows of a kind queue.bpf.lua's body wrote, without the kind
rows() {
	awk -F'\t' -v OFS='\t' -v kind="$1" '$1 == kind {sub(/^[^\t]*\t/, ""); print}' "$ROWS"
}

# the record of each push of one frame, as the shell pops it, against the bytes its codec packs
packs() {
	local queue kind got owed
	luaebpf_verdict numbered frame1 > /dev/null
	while read -r queue kind; do
		got=$(luaebpf_popped "$queue")
		owed=$(rows "$kind")
		[ "$got" = "$owed" ] || echo "$queue holds '$got', and codec:pack writes '$owed'"
	done < <(printf '%s\n' "filled ones" "events record")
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
	local name queue
	while read -r name queue; do
		[ "$(luaebpf_verdict "$name" frame1)" = "$ABORTED" ] || echo "$name did not return XDP_ABORTED"
		[ "$(luaebpf_popped "$queue")" = absent ] || echo "$queue holds what a stopped push packed"
	done < <(printf '%s\n' "wide wides" "widefield tables")
}

output=$(luaebpf_compile queue) || { comment "$output"; fail "luaebpf: queue.bpf.lua did not compile"; }
ROWS="$LUAEBPF_WORK/rows.txt"

output=$(luaebpf_loadall queue) || { comment "$output"; fail "luaebpf: the pushes did not verify"; }
ktap_pass "luaebpf: every program that pushes to a queue verifies"

luaebpf_case "a push queues the bytes codec:pack writes, zero over the padding and a bitfield" packs
luaebpf_scriptcase "a kernel script pops one record per packet of a stream, in order" streams
luaebpf_case "a push to a full queue answers false, and the queue holds the records it took first" overruns
luaebpf_case "a value past its spec stops the program before the push" stops
luaebpf_logcase "a value past its spec logs string.pack's error at the push's line" \
	luaebpf_logs wide "$(luaebpf_logline queue "wides:push(" "unsigned overflow")" frame1
rm -rf "$LUAEBPF_PINS"

# every row is one program file declaring its queues, so only the function's first line, line 10,
# differs
row() {
	local name="$1" message="$2" body="$3"
	{
		echo 'local map = require("bpf.map")'
		echo 'local struct = require("crater.struct")'
		echo 'local xdp = require("bpf.xdp")'
		echo 'local action = require("linux.xdp").action'
		echo 'local pair = struct{size = 8, fields = {{name = "a", offset = 0, size = 4},' \
			'{name = "b", offset = 4, size = 1}},' \
			'bitfields = {{name = "flag", offset = 5, size = 1, shift = 0, mask = 1}}}'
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
STRUCT="holds a struct; its value is a table of its fields"
COPIED="a map key or value cannot be copied in a compiled function"

row known "the map value -1 does not fit 'I4'" 'seen:push(-1)'
row knownfield "the map value field 'b' 256 does not fit 'I1'" 'both:push({a = queue, b = 256})'
row novalue "a push to 'seen' takes one value, not 0" 'seen:push()'
row twovalues "a push to 'both' takes one value, not 2" 'both:push(queue, 1)'
row notnumber "a map value is a number here" 'seen:push(true)'
row scalartable "a map value is a number here" 'seen:push({a = queue})'
row structnumber "the queue 'both' $STRUCT" 'both:push(queue)'
row lacks "the map value lacks field 'b'" 'both:push({a = queue})'
row nofield "a map value has no field 'c'" 'both:push({a = queue, b = 1, c = 1})'
row bitfield "a map value has no field 'flag'" 'both:push({a = queue, b = 1, flag = 1})'
row fieldboolean "a map key or value field is a number here" 'both:push({a = true, b = 1})'
row copy "$COPIED" 'local one = {a = 1, b = 1} local two = one both:push(two)'
row movedback "$COPIED" 'local one = {a = 1, b = 1} local two = one one.b = queue one = two both:push(one)'
row conditional "the queue 'both' $STRUCT" \
	'local one, busy = {a = 1, b = 1}, queue == 0 both:push(busy and one)'
row misaligned "a push stores a field whole, and 2 is not a multiple of its 4 bytes" 'odds:push({a = 1, b = queue})'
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

