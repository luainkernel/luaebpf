#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Runs all luaebpf tests and reports aggregated KTAP results.
#
# Usage: sudo bash tests/run.sh

DIR="$(dirname "$(readlink -f "$0")")"
FAILED=0

# the KTAP helpers every case sources, which tests_install takes from the Lunatik checkout
LIB=/usr/local/share/luaebpf/tests/lib.sh
[ -r "$LIB" ] || { echo "luaebpf: $LIB is missing; run make tests_install" >&2; exit 1; }

SEP=""
CASES="helpers host scripts standalone object check types order pass lineinfo arith divzero verdict branch forconst forvar call"
CASES="$CASES btfview ctx packet bounds nonlinear mark vlan mapget mapset lpm percpu queue struct structkey view far refuse"
CASES="$CASES count budget scheduler license device links callback miss partition nobtf report command relink alone"

for t in $CASES; do
	echo "${SEP}# --- $t.sh ---"
	SEP=$'\n'
	bash "$DIR/$t.sh" || FAILED=$((FAILED+1))
done

exit $FAILED

