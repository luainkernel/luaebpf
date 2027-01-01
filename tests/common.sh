#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Helpers the luaebpf cases share: the toolchain check that turns a missing tool into a skip, the
# check of Lunatik and its module's BTF that does the same for a case calling the kernel Lua runtime,
# the directory a compile reads the kernel scripts from, the compile into a scratch directory, in
# either byte order, the kernel's BTF swapped into the other, the load into a pin root, the
# differential run against the oracle a program file's own body wrote while it compiled, the line a
# stop writes into the trace ring and the count it adds at its place, and, for the cases of
# `luaebpf run`, the device they attach to and what a refused run may not leave behind.
# Source this file, and the lib.sh installed beside it, from each case.

# the program files install beside the cases, out of the tree the kernel's require reads
LUAEBPF_SRC=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
LUAEBPF_SCRIPTS=/lib/modules/lua/tests_luaebpf
LUAEBPF_PINS=/sys/fs/bpf/tests_luaebpf
LUAEBPF_KERNELCHUNK=$LUAEBPF_SCRIPTS/kernelchunk.lua
LUAEBPF_MAPS=/sys/fs/bpf/tests_luaebpf/maps
# the root of a case's `luaebpf run`, which a case that removes $LUAEBPF_PINS still has a parent for
LUAEBPF_ROOT=/sys/fs/bpf/tests_luaebpf_run
LUAEBPF_DEV=tests_luaebpf0
LUAEBPF_PEER=tests_luaebpf1
LUAEBPF_WORK=
# the kernel scripts a case runs, which the cleanup stops; set before luaebpf_start
LUAEBPF_RUNS=

cleanup() {
	local name
	for name in $LUAEBPF_RUNS; do
		lunatik stop "tests_luaebpf/$name" > /dev/null 2>&1
	done
	rm -rf "$LUAEBPF_PINS" "$LUAEBPF_ROOT"
	rm -f "$LUAEBPF_KERNELCHUNK"
	# both ends: a killed case can leave the peer with another device, or in a namespace
	ip link del "$LUAEBPF_DEV" 2>/dev/null
	ip link del "$LUAEBPF_PEER" 2>/dev/null
	[ -n "$LUAEBPF_WORK" ] && rm -rf "$LUAEBPF_WORK"
	return 0
}

# why the case cannot run, or nothing at all
luaebpf_reason() {
	command -v luaebpf  >/dev/null || { echo "luaebpf is not installed; run make and make install"; return; }
	command -v bpftool  >/dev/null || { echo "bpftool is not installed"; return; }
	mountpoint -q /sys/fs/bpf      || { echo "/sys/fs/bpf is not mounted"; return; }
	[ -r /sys/kernel/btf/vmlinux ] || { echo "the kernel publishes no BTF"; return; }
	[ -r "$LUAEBPF_SRC/pass.bpf.lua" ] || { echo "the program files are not installed"; return; }
}

# why a case cannot load a program calling the kernel Lua runtime through the kfunc of Lunatik's
# <module>, which libbpf resolves in the module's BTF, or nothing at all
luaebpf_kfunc() {
	command -v lunatik > /dev/null || { echo "Lunatik is not installed"; return; }
	lunatik load > /dev/null 2>&1
	[ -r "/sys/kernel/btf/$1" ] || echo "$1 publishes no BTF; run make btf_install, then make install"
}

# whether the running kernel takes the may_goto header a loop without a proven bound carries
luaebpf_maygoto() {
	[ "$(printf '%s\n6.9\n' "$(uname -r | cut -d. -f1,2)" | sort -V | head -1)" = "6.9" ]
}

# luaebpf_start <plan> [<module>]: the plan, the skips a missing tool, or the module's missing BTF
# where the case's programs call the kernel Lua runtime through <module>'s kfunc, turns every case
# into, and a scratch directory of its own
luaebpf_start() {
	local reason
	ktap_header
	ktap_plan "$1"
	reason=$(luaebpf_reason)
	[ -z "$reason" ] && [ -n "${2:-}" ] && reason=$(luaebpf_kfunc "$2")
	if [ -n "$reason" ]; then
		skip_script "luaebpf: $reason"
	fi
	cleanup
	LUAEBPF_WORK=$(mktemp -d)
	mkdir -p "$LUAEBPF_PINS"
	# BPF_PROG_TEST_RUN on XDP refuses anything shorter than an ethernet header
	printf '\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\x08\x00' > "$LUAEBPF_WORK/packet.bin"
	mark_dmesg
}

# the directory the module <name> of luaebpf is installed in
luaebpf_installed() {
	lua5.5 "$LUAEBPF_SRC/searchpath.host.lua" "$1"
}

# the directory a compile reads the kernel scripts from: the one an installed Lunatik fills, or
# luaebpf's own
luaebpf_scripts() {
	local scripts=/lib/modules/lua
	[ -e "$scripts/crater/class.lua" ] || scripts="$(luaebpf_installed luaebpf.proto)/standalone/scripts"
	echo "$scripts"
}

# luaebpf_standalone <command>...: the command where Lunatik's install is hidden
luaebpf_standalone() {
	unshare --mount sh -c 'mount -t tmpfs none /lib/modules/lua && mount -t tmpfs none /usr/local/sbin &&
		! command -v lunatic && exec "$@"' sh "$@"
}

# compiles an installed program file; the body runs here, so its oracle lands in the scratch
# directory beside the object
luaebpf_compile() {
	local name="$1"
	( cd "$LUAEBPF_WORK" && LUAEBPF_DROP="${2:-}" \
		luaebpf -o "$LUAEBPF_WORK/$name.bpf.o" "$LUAEBPF_SRC/$name.bpf.lua" ) 2>&1
}

# no type argument: the section a program's entry sits in is what libbpf reads its type from.
# The map directory is made here rather than once, since a case may clear the pin root between
# two loads of its own.
luaebpf_loadall() {
	mkdir -p "$LUAEBPF_MAPS"
	bpftool prog loadall "$LUAEBPF_WORK/$1.bpf.o" "$LUAEBPF_PINS" pinmaps "$LUAEBPF_MAPS" 2>&1
}

# the verifier's own log: the Lua line it quotes, the may_goto header before the kernel rewrites
# it into a loop counter, and the instruction budget each program cost
luaebpf_verbose() {
	mkdir -p "$LUAEBPF_MAPS"
	bpftool -d prog loadall "$LUAEBPF_WORK/$1.bpf.o" "$LUAEBPF_PINS" pinmaps "$LUAEBPF_MAPS" 2>&1
}

# luaebpf_started <script> [<option>...]: the kernel script started by lunatik run with the options
# given, or the case failed with what the run said
luaebpf_started() {
	local script="$1" output
	shift
	output=$(lunatik run "$@" "$script" 2>&1)
	[ -z "$output" ] || { comment "$output"; fail "luaebpf: $script did not start"; }
}

# the verdict bpftool prog run prints for the program and the arguments it is given
luaebpf_returned() {
	bpftool prog run "$@" 2>&1 | grep -oP 'Return value: \K[0-9]+'
}

# luaebpf_verdict <name> [<context> [<out> [<repeat>]]]: one program over the packet and the context
# the row named, or over the fourteen bytes BPF_PROG_TEST_RUN demands of an XDP program where a row
# named none, <repeat> times, the context it leaves written to <out>
luaebpf_verdict() {
	local name="$1" context="${2:-}" out="${3:-}" count="${4:-}" data="$LUAEBPF_WORK/packet.bin" args=()
	if [ -n "$context" ]; then
		data="$LUAEBPF_WORK/$context.bin"
		args=(ctx_in "$LUAEBPF_WORK/$context.ctx")
		[ -n "$out" ] && args+=(ctx_out "$out")
	fi
	[ -n "$count" ] && args+=(repeat "$count")
	luaebpf_returned pinned "$LUAEBPF_PINS/$name" data_in "$data" "${args[@]}"
}

# why a case cannot read the line a stop logs, which bpf_trace_printk writes into the trace ring, or
# nothing at all
luaebpf_tracing() {
	[ -r "$TRACING/trace" ] || { echo "there is no trace ring at $TRACING"; return; }
	[ "$(cat "$TRACING/tracing_on")" = 1 ] || echo "tracing is off"
}

# luaebpf_logline <name> <pattern> <reason> [<nth>]: the line a stop of the program file <name>.bpf.lua
# logs at the line <pattern> matches first, or <nth>, its chunk named as the compile names it
luaebpf_logline() {
	local at
	at=$(grep -nF -- "$2" "$LUAEBPF_SRC/$1.bpf.lua" | sed -n "${4:-1}p" | cut -d: -f1)
	echo "$LUAEBPF_SRC/$1.bpf.lua:$at: $3"
}

# the lines of the trace ring a compiled function's stop wrote, a Lua chunk and line each, without
# the task, the CPU and the time the ring writes before them
luaebpf_traced() {
	sed -n 's/^.* bpf_trace_printk: //p' "$TRACING/trace" | grep -E '\.lua:[0-9]+: '
}

# empties the trace ring, as mark_dmesg empties the log: a ring that laps drops a page of its oldest
# lines at once, so no count of the lines it held before a run marks where that run's lines begin
luaebpf_mark() {
	: > "$TRACING/trace"
}

# luaebpf_logged <program> [<context> [<out> [<repeat>]]]: the lines a run of <program>, as
# luaebpf_verdict runs it, writes into the trace ring
luaebpf_logged() {
	# v6.15 and later: the load enables the event bpf_trace_printk writes from a work item
	awaited grep -qx 1 "$TRACING/events/bpf_trace/bpf_trace_printk/enable"
	luaebpf_mark
	luaebpf_verdict "$@" > /dev/null
	luaebpf_traced
}

# the counts of the stops of the object luaebpf_loadall loaded, `<count>\t<line>` per place in the
# order of their entries, read as `luaebpf --errors` reads them: bpftool pins the map of the
# lines by its section's name, which the case pins again under the one `luaebpf run` gives it
luaebpf_counts() {
	local lines="$LUAEBPF_MAPS/luaebpf_errors-lines"
	[ -e "$lines" ] || bpftool map pin pinned "$LUAEBPF_MAPS/_data_luaebpf_errors" "$lines" 2>/dev/null
	lua5.5 "$LUAEBPF_SRC/counts.host.lua" "$LUAEBPF_MAPS"
}

# luaebpf_counted <before> <after> <line> <n>: the counts went from <before> to <after>, as
# luaebpf_counts prints them, by <n> at the place of <line> and by none at another, or what they did
# is printed
luaebpf_counted() {
	local expected
	cut -f2- <<< "$1" | grep -qxF -- "$3" || { echo "no place logs '$3'"; return; }
	expected=$(LINE="$3" awk -F'\t' -v OFS='\t' -v n="$4" '$2 == ENVIRON["LINE"] {$1 += n} {print}' <<< "$1")
	[ "$2" = "$expected" ] || echo "the counts went from '$1' to '$2', not by $4 at '$3' alone"
}

# luaebpf_logs <program> <line> [<context>]: one run of <program> logs <line> and nothing else, and
# counts one stop at its place and none at another, or what it logged and counted is printed
luaebpf_logs() {
	local name="$1" line="$2" lines before
	shift 2
	before=$(luaebpf_counts)
	lines=$(luaebpf_logged "$name" "$@")
	[ "$lines" = "$line" ] || echo "$name logged '${lines:-nothing}', not '$line' alone"
	luaebpf_counted "$before" "$(luaebpf_counts)" "$line" 1
}

# luaebpf_case <title> <check>...: the case passes where the check prints nothing, and fails with what
# it printed
luaebpf_case() {
	local title="$1" output
	shift
	output=$("$@")
	[ -z "$output" ] || { comment "$output"; ktap_fail "luaebpf: $title"; return; }
	ktap_pass "luaebpf: $title"
}

# luaebpf_logcase <title> <check>...: luaebpf_case over a check of luaebpf_logs calls, which skips
# where the case cannot read the trace ring
luaebpf_logcase() {
	local reason
	reason=$(luaebpf_tracing)
	[ -z "$reason" ] || { ktap_skip "luaebpf: $1 ($reason)"; return; }
	luaebpf_case "$@"
}

# the value bpftool prints of an entry, on one line: it prints a long one after "value:" on that line or
# on the lines below it
luaebpf_value() {
	sed -n '/value:/,$p' | sed 's/.*value://' | tr -s ' \n' ' ' | sed 's/^ *//; s/ *$//'
}

# luaebpf_scriptcase <title> <check>...: luaebpf_case over a check that runs a kernel script, which skips
# where Lunatik is not installed
luaebpf_scriptcase() {
	command -v lunatik > /dev/null || { ktap_skip "luaebpf: $1 (Lunatik is not installed)"; return; }
	luaebpf_case "$@"
}

# what a pinned map holds under a key, as bpftool prints it, on one line, or "absent"
luaebpf_lookup() {
	local out
	out=$(bpftool map lookup pinned "$LUAEBPF_MAPS/$1" key $2 2>&1) || { echo absent; return; }
	luaebpf_value <<< "$out"
}

# the oldest record of a pinned queue, taken out of it, as luaebpf_lookup prints a value, or "absent"
luaebpf_popped() {
	local out
	out=$(bpftool map pop pinned "$LUAEBPF_MAPS/$1" 2>&1) || { echo absent; return; }
	luaebpf_value <<< "$out"
}

# what the program <name> kept in the map corpus.lua declares, under the key the program file's
# body wrote beside the object: its eight bytes read in the host's byte order, the kernel's, or
# "absent"
luaebpf_kept() {
	local key bytes byte hex= order
	key=$(awk -F'\t' -v name="$1" '$1 == name {print $2}' "$LUAEBPF_WORK/keys.txt")
	bytes=$(luaebpf_lookup results "$key")
	[ "$bytes" = absent ] && { echo absent; return; }
	order=$(host_order)
	for byte in $bytes; do
		if [ "$order" = little ]; then hex=$byte$hex; else hex=$hex$byte; fi
	done
	echo $((16#$hex))
}

# luaebpf_keeps <name> [<context> [<out>]]: what the program keeps when prog run runs it, as
# luaebpf_verdict runs it
luaebpf_keeps() {
	luaebpf_verdict "$@" > /dev/null
	luaebpf_kept "$1"
}

# seeds each map from the shell with the entries of the rows the program file's body wrote as
# `seed <map> <key> <value>`, the key and the value in bytes
luaebpf_seed() {
	local kind name key value
	while IFS=$'\t' read -r kind name key value; do
		[ "$kind" = seed ] || continue
		bpftool map update pinned "$LUAEBPF_MAPS/$name" key $key value $value \
			|| fail "luaebpf: the shell could not seed $name"
	done < "$LUAEBPF_WORK/rows.txt"
}

# luaebpf_finds <group>: each lookup of the rows `expect <group> <program> <context> <value>` whose
# program kept another value than the row owes, or nothing
luaebpf_finds() {
	local kind group name context value got
	while IFS=$'\t' read -r kind group name context value; do
		[ "$kind" = expect ] && [ "$group" = "$1" ] || continue
		got=$(luaebpf_keeps "$name" "$context")
		[ "$got" = "$value" ] || echo "$name on $context kept '$got', not '$value'"
	done < "$LUAEBPF_WORK/rows.txt"
}

# luaebpf_writes <what>: each write of the rows `wrote <what> <program> <context> <map> <key> <value>`,
# run on its frame, after which the shell reads another value under the key's bytes, or nothing
luaebpf_writes() {
	local kind what name context target key value got
	while IFS=$'\t' read -r kind what name context target key value; do
		[ "$kind" = wrote ] && [ "$what" = "$1" ] || continue
		luaebpf_verdict "$name" "$context" > /dev/null
		got=$(luaebpf_lookup "$target" "$key")
		[ "$got" = "$value" ] || echo "$name: $target holds '$got' under the key, not '$value'"
	done < "$LUAEBPF_WORK/rows.txt"
}

# every row of the oracle against the program of the same name: it returns the verdict its row
# wrote, the default it declared or, where the interpreter raised, the error verdict of its type,
# and keeps what the interpreter kept, nothing where the interpreter raised
luaebpf_differential() {
	local name value verdict context got kept mismatch=0
	while IFS=$'\t' read -r name value verdict context; do
		got=$(luaebpf_verdict "$name" "$context")
		kept=$(luaebpf_kept "$name")
		if [ "$got" != "$verdict" ]; then
			echo "$name: returned '$got', not the verdict its row owes, '$verdict'"
			mismatch=$((mismatch + 1))
		elif [ "$kept" != "$value" ]; then
			echo "$name: kept '$kept', the interpreter '$value'"
			mismatch=$((mismatch + 1))
		fi
	done < "$LUAEBPF_WORK/oracle.txt"
	[ "$mismatch" -eq 0 ]
}

# luaebpf_written <name> [<option>...]: compiles a program file the case wrote into the scratch
# directory, with the options given, its output left to the caller
luaebpf_written() {
	local name="$1"
	shift
	( cd "$LUAEBPF_WORK" && luaebpf "$@" -o "$LUAEBPF_WORK/$name.bpf.o" "$LUAEBPF_WORK/$name.bpf.lua" )
}

# luaebpf_refuses <name> <pattern> [<option>...]: a refused construct, the program file compiled with
# the options given: the message names the file and the line, the CLI exits non-zero, and no object
# is left behind
luaebpf_refuses() {
	local name="$1" pattern="$2" out
	shift 2
	rm -f "$LUAEBPF_WORK/$name.bpf.o"
	out=$(luaebpf_written "$name" "$@" 2>&1)
	if [ $? -eq 0 ]; then
		echo "$name: compiled, and the construct should have been refused"
		return 1
	fi
	if ! echo "$out" | grep -qF "$pattern"; then
		echo "$name: expected '$pattern', got: $out"
		return 1
	fi
	if [ -e "$LUAEBPF_WORK/$name.bpf.o" ]; then
		echo "$name: an object was written for a refused program"
		return 1
	fi
	return 0
}

# luaebpf_refused <name> <pattern> [<option>...]: the row luaebpf_refuses decides, with what it said
luaebpf_refused() {
	local output
	output=$(luaebpf_refuses "$@")
	if [ $? -ne 0 ]; then
		comment "$output"
		ktap_fail "luaebpf: $1"
	else
		ktap_pass "luaebpf: $1 is refused with its message"
	fi
}

# luaebpf_declared <name> <message> <declaration>: a program file whose body makes <declaration>, its
# fifth line, one the object cannot carry, is refused at that line with <message>
luaebpf_declared() {
	local name="$1" message="$2" declaration="$3"
	{
		echo 'local map = require("bpf.map")'
		echo 'local struct = require("crater.struct")'
		echo 'local xdp = require("bpf.xdp")'
		echo 'local action = require("linux.xdp").action'
		echo "$declaration"
		echo 'return xdp.program(function(_) return 0 end, {default = action.PASS})'
	} > "$LUAEBPF_WORK/$name.bpf.lua"
	luaebpf_refused "$name" "$name.bpf.lua:5: $message"
}

# luaebpf_ordered <order> <name> [<option>...]: the program file <name> compiled, with the options
# given, from a copy whose first line sets luaebpf.emit.bigendian to <order>, little or big, in a
# directory of that order's own, so the copy carries the name the object takes
luaebpf_ordered() {
	local order="$1" name="$2" dir="$LUAEBPF_WORK/$1" bigendian=false
	shift 2
	[ "$order" = big ] && bigendian=true
	mkdir -p "$dir"
	{
		echo "require(\"luaebpf.emit\").bigendian = $bigendian"
		cat "$LUAEBPF_SRC/$name.bpf.lua"
	} > "$dir/$name.bpf.lua"
	# the copy by its name alone, so the line each stop logs names one chunk in either order
	( cd "$dir" && luaebpf "$@" -o "$dir/$name.bpf.o" "$name.bpf.lua" ) 2>&1
}

# luaebpf_swapped <btf> <out>: the raw BTF <btf> written to <out> in the other byte order. Past the
# magic, the version and the flags, every field of the header and of the types is a word, as
# libbpf's btf_bswap_hdr and btf_bswap_type_rest swap them, and the strings are bytes
luaebpf_swapped() {
	lua5.5 "$LUAEBPF_SRC/swapped.host.lua" "$1" "$2"
}

# the object <name> compiled into, run on the case's device by `luaebpf run`
luaebpf_run() {
	luaebpf run --dev="$LUAEBPF_DEV" "$LUAEBPF_WORK/$1.bpf.o" "$LUAEBPF_ROOT" 2>&1
}

# a veth pair of the suite's own, so a case of `luaebpf run` never races tests/xdp on lunatik0
luaebpf_device() {
	ip link add "$LUAEBPF_DEV" type veth peer name "$LUAEBPF_PEER" || return 1
	ip link set "$LUAEBPF_DEV" up && ip link set "$LUAEBPF_PEER" up
}

# the id of the program a device carries by XDP or by tcx, $LUAEBPF_DEV unless one is named, or
# nothing; bpftool prints an XDP program as `driver id` and a tcx one as `prog_id`
luaebpf_attached() {
	bpftool net show dev "${1:-$LUAEBPF_DEV}" | grep -oP '(driver id|prog_id) \K[0-9]+'
}

# what a refused run may not leave behind
luaebpf_residue() {
	local left=
	[ -d "$LUAEBPF_ROOT" ] && left="$left a pin root"
	[ -n "$(luaebpf_attached)" ] && left="$left a program on $LUAEBPF_DEV"
	echo "$left"
}

# luaebpf_undone <title> <name> <status> <pattern>: luaebpf_run <name> exits <status> with a message
# matching <pattern> and leaves nothing behind. The teardown runs before the checks, so a failing row
# leaves the next one a clean device.
luaebpf_undone() {
	local title="$1" name="$2" expected="$3" pattern="$4" output status left
	output=$(luaebpf_run "$name")
	status=$?
	left=$(luaebpf_residue)
	luaebpf stop "$LUAEBPF_ROOT" > /dev/null 2>&1
	if [ "$status" -ne "$expected" ]; then
		comment "the run exited $status, not $expected"
	elif ! grep -qE "$pattern" <<< "$output"; then
		comment "the message does not match '$pattern'"
	elif [ -n "$left" ]; then
		comment "the run left$left"
	else
		ktap_pass "luaebpf: $title"
		return 0
	fi
	comment "$output"
	ktap_fail "luaebpf: $title"
	return 1
}

