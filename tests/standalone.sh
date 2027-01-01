#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests that a program file compiles on a host without Lunatik, which a mount namespace of its own
# stands for: an empty tmpfs hides /lib/modules/lua, where Lunatik installs the kernel scripts and what
# its links under the host's Lua path name, and another /usr/local/sbin, where it installs lunatic and
# the CLI, so what the compile reads is luaebpf's.
#   - luaebpf.compile, called there, compiles scripts.bpf.lua, whose body reads crater.class from the
#     kernel scripts luaebpf installs, and tcview.bpf.lua, whose body requires crater.struct and
#     linux.tc
#   - luaebpf.errors, called there too, reads linux.errno, and finds no error under a root that pins
#     no program
#   - the object of scripts.bpf.lua loads and returns the PASS its body read there
# That a host with Lunatik reads /lib/modules/lua first is the scripts and the host cases'.
#
# Usage: sudo bash tests/standalone.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

PASS=2 # XDP_PASS

trap cleanup EXIT

luaebpf_start 2

output=$(cd "$LUAEBPF_WORK" && luaebpf_standalone lua5.5 "$LUAEBPF_SRC/standalone.host.lua" "$LUAEBPF_PINS" \
	"$LUAEBPF_SRC/scripts.bpf.lua" scripts.bpf.o "$LUAEBPF_SRC/tcview.bpf.lua" tcview.bpf.o 2>&1) \
	|| { comment "$output"; fail "luaebpf: a program file does not compile without Lunatik"; }
found=$(cat "$LUAEBPF_WORK/class.txt")
[[ "$found" = @*/luaebpf/standalone/scripts/crater/class.lua ]] \
	|| fail "luaebpf: crater.class is read from $found, not the kernel scripts luaebpf installs"
ktap_pass "luaebpf: a program file compiles without Lunatik, from the kernel scripts luaebpf installs"

output=$(luaebpf_loadall scripts) || { comment "$output"; fail "luaebpf: the object did not load"; }
verdict=$(luaebpf_verdict scripts)
[ "$verdict" = "$PASS" ] || fail "luaebpf: the program returned '$verdict', not XDP_PASS"
ktap_pass "luaebpf: a program compiled without Lunatik loads and returns the verdict its body read"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

