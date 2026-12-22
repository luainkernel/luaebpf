#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests run.sh where the KTAP helpers every case sources, Lunatik's tests/lib.sh, are missing. A
# copy of run.sh runs alone in a scratch directory, in a mount namespace of its own whose tmpfs over
# Lunatik's tests directory hides lib.sh there and leaves the host's in place:
#   - it exits 1
#   - its message names Lunatik's make tests_install
#   - it runs no case: no "# --- <case>.sh ---" line is printed
# The copy has no case beside it, since bash goes on past a source it cannot read: a run.sh whose
# guard is gone would run every case beside it without its helpers, this one included.
#
# Usage: sudo bash tests/helpers.sh

DIR="$(dirname "$(readlink -f "$0")")"
LIB=/usr/local/share/lunatik/tests/lib.sh

source "$LIB"

CASES=3
WORK=

cleanup() {
	[ -n "$WORK" ] && rm -rf "$WORK"
	return 0
}
trap cleanup EXIT
cleanup

# held <what> <condition...>: the case of what run.sh does, which passes where the condition holds
held() {
	local title="luaebpf: run.sh $1 where Lunatik's lib.sh is missing"
	shift
	if "$@"; then
		ktap_pass "$title"
	else
		comment "exit status $status: $output"
		ktap_fail "$title"
	fi
}

ktap_header
ktap_plan $CASES

command -v unshare >/dev/null || skip_script "luaebpf: unshare is not installed"

WORK=$(mktemp -d)
cp "$DIR/run.sh" "$WORK/" || fail "luaebpf: run.sh could not be copied"

mark_dmesg

output=$(unshare -m sh -c 'mount -t tmpfs none "$1" && exec bash "$2"' sh "${LIB%/*}" "$WORK/run.sh" 2>&1)
status=$?

held "exits 1" [ $status -eq 1 ]
held "names Lunatik's make tests_install" grep -qF "run Lunatik's make tests_install" <<< "$output"
held "runs no case" [ "$(grep -c '^# --- ' <<< "$output")" -eq 0 ]

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

