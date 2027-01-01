#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the compiler host: lunatic compiling a program file, and the CLI's Lua running the body
# from that chunk, rewritten in its own numbering.
#   - the body computes as the kernel does: 10 / 4 is the integer 2, and "10" // 3 is 3, which
#     takes the metamethod event the rewrite renumbers; it requires bpf.xdp, linux.xdp.action
#     and luaebpf.proto, and a module installed as the stripped chunk lunatic writes, whose own
#     10 / 4 is 2
#   - no module of the host but a luaebpf.* one stands in for a kernel script: crater.class and
#     crater.struct come from the kernel scripts though a Lua module on LUA_PATH_5_5 and a C one on
#     LUA_CPATH_5_5 carry their names, and a luaebpf.* module the compiler itself does not load is
#     reached through the host's path
#   - the compiler's own read of linux.bpf, for the kernel's stack limit, comes from the kernel
#     scripts too, though a Lua module on LUA_PATH_5_5 carries that name
#   - luaebpf.proto.read hands back a function's own bytecode: its numparams, maxstacksize, first
#     opcode, first line and source are asserted in the body, and a '/' reads as IDIV
#   - a function and the one it returns, and two functions, written on one line, each read as
#     themselves
#   - xdp.program, which the CLI's Lua compiled from source, is refused as a compiled function, and
#     string.len, a C function, at the line that asks proto.read for it
# The body asserts and raises, so the case reads what luaebpf printed and its exit status.
#
# Usage: sudo bash tests/host.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 2

# BYTECODE=1 installs a module as the stripped chunk lunatic writes
echo 'return {width = 10 / 4}' > "$LUAEBPF_WORK/kernelchunk.lua"
PATH="$(luaebpf_installed luaebpf.proto)/standalone:$PATH" lunatic -s -o "$LUAEBPF_KERNELCHUNK" \
	"$LUAEBPF_WORK/kernelchunk.lua" || fail "luaebpf: lunatic wrote no chunk"

# modules the host installs, named as kernel scripts; the C one is an empty file, which the C
# searcher would hand to dlopen ahead of the kernel scripts
shadow="$LUAEBPF_WORK/shadow"
mkdir -p "$shadow/crater"
echo 'return function() end' > "$shadow/crater/class.lua"
: > "$shadow/crater/struct.so"
mkdir "$shadow/linux"
echo 'return {}' > "$shadow/linux/bpf.lua"

# a luaebpf.* module only the host's path carries
mkdir "$shadow/luaebpf"
echo 'return "host"' > "$shadow/luaebpf/probe.lua"

# the versioned names are what lua5.5 reads first, whatever the environment exports
output=$(LUAEBPF_KERNEL=$(luaebpf_scripts) LUA_PATH_5_5="$shadow/?.lua;;" LUA_CPATH_5_5="$shadow/?.so;;" \
	luaebpf_compile host)
if [ $? -ne 0 ]; then
	comment "$output"
	fail "luaebpf: the body does not run lunatic's bytecode, reads a host module, or hands over other bytecode"
fi
ktap_pass "luaebpf: the body runs lunatic's bytecode, reads no host module, and hands over that bytecode"

[ -s "$LUAEBPF_WORK/host.bpf.o" ] || fail "luaebpf: no object was written"
ktap_pass "luaebpf: luaebpf writes the object -o names"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

