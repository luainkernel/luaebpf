#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests each case of the suite run alone where the KTAP helpers it sources, the lib.sh make
# tests_install puts beside it, are missing. Every .sh beside this one but run.sh, common.sh and
# lib.sh, this one included, is a case: its lines through its first source, with lib.sh's path named
# as a file of a scratch directory, which holds none, run there with a line after them that exits 0:
#   - it exits 1, at that source
# Only those lines run, so a case that goes on past the source runs none of its body here. A case
# that sources nothing fails, and is not run.
#
# Usage: sudo bash tests/alone.sh

DIR="$(dirname "$(readlink -f "$0")")"
LIB=/usr/local/share/luaebpf/tests/lib.sh

source "$LIB" || exit 1

WORK=

cleanup() {
	[ -n "$WORK" ] && rm -rf "$WORK"
	return 0
}
trap cleanup EXIT
cleanup

cases=()
for path in "$DIR"/*.sh; do
	case "${path##*/}" in
	run.sh|common.sh|lib.sh) ;;
	*) cases+=("$path") ;;
	esac
done

ktap_header
ktap_plan ${#cases[@]}

WORK=$(mktemp -d)

mark_dmesg

for path in "${cases[@]}"; do
	name=${path##*/}
	title="luaebpf: $name run alone exits 1 at its source of a missing lib.sh"
	grep -q '^source ' "$path" || { comment "$name sources nothing"; ktap_fail "$title"; continue; }
	{ sed -n '1,/^source /p' "$path" | sed "s|$LIB|$WORK/lib.sh|"; echo 'exit 0'; } > "$WORK/$name"
	output=$(bash "$WORK/$name" 2>&1)
	status=$?
	if [ $status -eq 1 ]; then
		ktap_pass "$title"
	else
		comment "exit status $status: $output"
		ktap_fail "$title"
	fi
done

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

