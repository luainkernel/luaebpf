#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the calls of luaebpf.loader that read what a running script's links and maps are, and
# links.update of luaebpf.links, which gives its links the programs of a new object. Each row attaches a
# program file with `luaebpf run` on the suite's device and drives the calls from relink.host.lua; the
# tcx rows skip where the loader has no tcx.
#   - link:info reads an XDP link's type and the program the device carries
#   - link:info reads the link at XDP and at each tcx hook, its type, its hook and the program the
#     device carries, and programs reads each program's name, type and hook from its section, of a
#     file with a program at each; tcx
#   - chain reads at each tcx hook the program and the link its pin there holds; tcx
#   - map:info of a map a run pinned answers what maps answers of the file that declared it, and maps
#     lists a file's declared maps, and not the map of the counts it declares too
#   - a load that names a map the root pins pins nothing: the root lists what it listed, the map
#     keeps the entry the shell wrote, and the link runs the program it ran
#   - an update gives an XDP link the program of the new object, which the device then carries, the
#     link keeping its id, and the program reads the map the load named, the one the root pins, with
#     its entry
#   - pin then pins the maps that load created, the map the new object adds and the map of the counts
#     and the lines of its places, the ones the new program reads
#   - an update gives the two tcx links the programs of the new object at once, which the device then
#     carries, each link keeping its id and the XDP link its program; tcx
#   - a list whose second link the kernel refuses, an XDP link given a TC program, answers the
#     refusal, and the first link, a tcx one, runs its old program again; tcx
#   - an error raised as the second link's update returns, as an interrupt's is, is answered, and both
#     links run their old programs again, and so does the first link of a refused list whose give-back
#     an error ends; tcx
#   - the refusal of a list whose first link refuses its old program back names that link, which runs
#     the new one; tcx. No kernel refuses it on demand, so the driver stands in for that update
#   - every update closes the links and the programs it opened, or the driver prints how many it left
#   - a list whose second pin holds no link, and one whose second program the object lacks, are each
#     refused with its message, and the first link runs the program it ran
#   - a load that names a map the object lacks is refused with its message, and the link it would
#     have updated runs the program it ran
#   - openlink and openmap of a path that pins nothing each answer nil and the message of the open,
#     openmap the error number after it, and map:lookup past a map's entries nil and the reason alone
#   - links.detach of a path that pins nothing answers nil and the message of the open, and of a map's
#     pin, which is no link, nil and the kernel's refusal after the pin's name
#   - a link, a map and the program of a loaded object dropped open hold three descriptors, and none
#     once the collector has run
#   - programs of a loaded object answers nil and a message naming the program where the process has
#     no descriptor left for it
#   - a closed link, a closed program, a closed map, a link, a map or an id where a call takes a
#     program, a program where it takes a link and a link where it takes a map each raise, naming what
#     is wrong
#
# Usage: sudo bash tests/relink.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 20
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"

ROOT="$LUAEBPF_ROOT"
LINK="$ROOT/side-$LUAEBPF_DEV-link"
# what bpftool prints of entry 0 of kept, an I8 array, once written stores 7 there
SEVEN="07 00 00 00 00 00 00 00"
# BPF_MAP_TYPE_ARRAY @ include/uapi/linux/bpf.h, then the sizes, the entries and the flags of kept
# and of added as their program files declare them
KEPT="2 4 8 4 0"
ADDED="2 4 4 2 0"

host() {
	lua5.5 "$LUAEBPF_SRC/relink.host.lua" "$@" 2>&1
}

# attaches the programs of the object <name> to the device, or the case failed with what the run said
attached() {
	local output
	output=$(luaebpf_run "$1") || { comment "$output"; fail "luaebpf: $1 did not run"; }
}

detached() {
	luaebpf stop "$ROOT" > /dev/null 2>&1
}

# the id bpftool prints first for a pinned object
pinid() {
	bpftool "$1" show pinned "$2" 2>/dev/null | grep -oP '^[0-9]+'
}

written() {
	bpftool map update pinned "$ROOT/kept" key 0 0 0 0 value 7 0 0 0 0 0 0 0
}

entry() {
	bpftool map lookup pinned "$ROOT/kept" key 0 0 0 0 2>&1 | grep -oP 'value: \K.*' | sed 's/ *$//'
}

# the ids of the maps the program <id> reads, each between commas
reads() {
	echo ",$(bpftool prog show id "$1" | grep -oP 'map_ids \K[0-9,]+'),"
}

# the type, the hook and the program of the link of each program of hooks.bpf.lua
hooked() {
	local program
	for program in driver ingress egress; do host linkinfo "$ROOT/$program-$LUAEBPF_DEV-link"; done
}

# the hook of each link whose program is another in $after than in $before
changed() {
	paste -d'|' <(echo "$before") <(echo "$after") | awk -F'|' '$1 != $2 {split($1, link, " "); print link[2]}'
}

# undoes <title> <message> <kept> <command> <program>=<new>...: a run of hooks.bpf.lua whose links the
# driver's <command> gives new programs answers <message>, and each link runs the program it ran but
# the one at the hook <kept>; skips where the loader has no tcx
undoes() {
	local title="$1" message="$2" kept="$3" command="$4" before after output status wrong swap pins=()
	shift 4
	[ -n "$TCX" ] || { ktap_skip "luaebpf: $title (the loader has no tcx)"; return; }
	for swap in "$@"; do pins+=("$ROOT/${swap%%=*}-$LUAEBPF_DEV-link=${swap#*=}"); done
	attached hooks
	before=$(hooked)
	output=$(host "$command" "$LUAEBPF_WORK/hooks.bpf.o" "$ROOT" - "${pins[@]}")
	status=$?
	after=$(hooked)
	detached
	wrong=$(
		[ "$status" -eq 1 ] && [ "$output" = "update: $message" ] || echo "the update exited $status: $output"
		[ "$(changed)" = "$kept" ] || echo "the update left the links '$after', from '$before'")
	luaebpf_case "$title" printf %s "$wrong"
}

for name in relink relinked hooks; do
	output=$(luaebpf_compile "$name") || { comment "$output"; fail "luaebpf: $name.bpf.lua did not compile"; }
done
TCX=
host hastcx > /dev/null && TCX=1

attached relink
info=$(host linkinfo "$LINK")
carried=$(luaebpf_attached)
detached
wrong=$([ -n "$carried" ] && [ "$info" = "xdp - $carried" ] ||
	echo "link:info answered '$info', the device carrying '$carried'")
luaebpf_case "link:info reads an XDP link's type and the program the device carries" printf %s "$wrong"

TITLE="link:info reads the link at each hook, and programs the section of each program"
CHAINS="chain reads the program and the link each tcx hook holds"
if [ -z "$TCX" ]; then
	ktap_skip "luaebpf: $TITLE (the loader has no tcx)"
	ktap_skip "luaebpf: $CHAINS (the loader has no tcx)"
else
	attached hooks
	links=$(hooked)
	carried=$(luaebpf_attached | sort)
	chains=$(for hook in ingress egress; do host chain "$LUAEBPF_DEV" "$hook"; done)
	ids=$(for hook in ingress egress; do pinid link "$ROOT/$hook-$LUAEBPF_DEV-link"; done)
	detached
	programs=$(host programs "$LUAEBPF_WORK/hooks.bpf.o")
	wrong=$(
		[ "$(cut -d' ' -f1,2 <<< "$links")" = $'xdp -\ntcx ingress\ntcx egress' ] ||
			echo "link:info read the links as '$links'"
		[ "$(cut -d' ' -f3 <<< "$links" | sort)" = "$carried" ] ||
			echo "link:info read programs the device does not carry, '$carried'"
		[ "$programs" = $'driver xdp -\ningress tcx ingress\negress tcx egress' ] ||
			echo "programs read the sections as '$programs'")
	luaebpf_case "$TITLE" printf %s "$wrong"
	held=$(paste -d' ' <(sed 1d <<< "$links" | cut -d' ' -f3) <(echo "$ids"))
	wrong=$([ "$(wc -w <<< "$held")" -eq 4 ] && [ "$chains" = "$held" ] ||
		echo "chain read '$chains', the links' pins holding '$held'")
	luaebpf_case "$CHAINS" printf %s "$wrong"
fi

attached relink
pinned=$(host mapinfo "$ROOT/kept")
detached
declared=$(host maps "$LUAEBPF_WORK/relink.bpf.o")
grown=$(host maps "$LUAEBPF_WORK/relinked.bpf.o")
wrong=$(
	[ "$pinned" = "$KEPT" ] || echo "map:info of kept answered '$pinned', not '$KEPT'"
	[ "$declared" = "kept $pinned" ] || echo "maps answered '$declared', map:info '$pinned'"
	[ "$grown" = "kept $KEPT"$'\n'"added $ADDED" ] || echo "maps of relinked.bpf.lua answered '$grown'")
luaebpf_case "map:info of a pinned map answers what maps answers of its file, which lists the declared maps" \
	printf %s "$wrong"

attached relink
written
before=$(ls "$ROOT")
program=$(host linkinfo "$LINK")
output=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept)
status=$?
after=$(ls "$ROOT")
running=$(host linkinfo "$LINK")
value=$(entry)
detached
wrong=$(
	[ "$status" -eq 0 ] && [ -z "$output" ] || echo "the load exited $status: $output"
	[ "$after" = "$before" ] || echo "the load changed the root to '$after'"
	[ "$value" = "$SEVEN" ] || echo "the load left kept '$value'"
	[ "$running" = "$program" ] || echo "the load alone changed the link from '$program' to '$running'")
luaebpf_case "a load naming a pinned map pins nothing and leaves the map its entries" printf %s "$wrong"

attached relink
written
link=$(pinid link "$LINK")
program=$(host linkinfo "$LINK")
output=$(host pin "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept "$LINK=side")
status=$?
running=$(host linkinfo "$LINK")
carried=$(luaebpf_attached)
relinked=$(pinid link "$LINK")
value=$(entry)
uses=$(reads "$carried")
kept=$(pinid map "$ROOT/kept")
added=$(pinid map "$ROOT/added")
errors=$(pinid map "$ROOT/luaebpf_errors")
listed=$(ls "$ROOT" | tr '\n' ' ')
detached
wrong=$(
	[ "$status" -eq 0 ] && [ -z "$output" ] || echo "the update exited $status: $output"
	[ -n "$carried" ] && [ "$running" = "xdp - $carried" ] && [ "$running" != "$program" ] ||
		echo "the update left the link '$running', from '$program', the device carrying '$carried'"
	[ -n "$link" ] && [ "$relinked" = "$link" ] || echo "the link's id went from '$link' to '$relinked'"
	[ -n "$kept" ] && [[ "$uses" == *",$kept,"* ]] && [ "$value" = "$SEVEN" ] ||
		echo "the new program reads '$uses', not the map kept, $kept, holding '$value'")
luaebpf_case "an update gives an XDP link the new program, which reads the map the load named" printf %s "$wrong"

wrong=$(
	[ "$listed" = "added kept luaebpf_errors luaebpf_errors-lines side-$LUAEBPF_DEV-link " ] ||
		echo "pin left the root holding '$listed'"
	[ -n "$added" ] && [ -n "$errors" ] && [[ "$uses" == *",$added,"* ]] && [[ "$uses" == *",$errors,"* ]] ||
		echo "the root pins added, '$added', and luaebpf_errors, '$errors', the new program reading '$uses'")
luaebpf_case "pin pins the maps the load created, the counts and the lines of the places among them" printf %s "$wrong"

TITLE="an update gives the tcx links the new programs, which the device then carries"
if [ -z "$TCX" ]; then
	ktap_skip "luaebpf: $TITLE (the loader has no tcx)"
else
	attached hooks
	before=$(hooked)
	links="$(pinid link "$ROOT/ingress-$LUAEBPF_DEV-link") $(pinid link "$ROOT/egress-$LUAEBPF_DEV-link")"
	output=$(host replace "$LUAEBPF_WORK/hooks.bpf.o" "$ROOT" - "$ROOT/ingress-$LUAEBPF_DEV-link=ingress" \
		"$ROOT/egress-$LUAEBPF_DEV-link=egress")
	status=$?
	after=$(hooked)
	relinked="$(pinid link "$ROOT/ingress-$LUAEBPF_DEV-link") $(pinid link "$ROOT/egress-$LUAEBPF_DEV-link")"
	carried=$(luaebpf_attached | sort)
	detached
	wrong=$(
		[ "$status" -eq 0 ] && [ -z "$output" ] || echo "the update exited $status: $output"
		[ "$(head -1 <<< "$after")" = "$(head -1 <<< "$before")" ] || echo "the update changed the XDP link"
		[ "$(sed -n 2p <<< "$after")" != "$(sed -n 2p <<< "$before")" ] &&
			[ "$(sed -n 3p <<< "$after")" != "$(sed -n 3p <<< "$before")" ] ||
			echo "a tcx link kept its program: '$before' became '$after'"
		[ "$(cut -d' ' -f3 <<< "$after" | sort)" = "$carried" ] ||
			echo "the links run '$after', the device carrying '$carried'"
		[ "$relinked" = "$links" ] || echo "the tcx links' ids went from '$links' to '$relinked'")
	luaebpf_case "$TITLE" printf %s "$wrong"
fi

REFUSED="couldn't update $ROOT/driver-$LUAEBPF_DEV-link: Invalid argument"
undoes "a link the kernel refuses gives the links updated before it their old programs back" \
	"$REFUSED" "" replace ingress=ingress driver=ingress
undoes "an update interrupted as a link takes its program gives every link its old one back" \
	"interrupted!" "" interrupt ingress=ingress egress=egress
undoes "an update refused and then interrupted gives the links updated their old programs back" \
	"$REFUSED" "" disrupt ingress=ingress driver=ingress
undoes "a link the kernel does not give its old program back is named, and keeps the new one" \
	"$REFUSED, and $ROOT/ingress-$LUAEBPF_DEV-link keeps the new program: Device or resource busy" ingress \
	withhold ingress=ingress driver=ingress

attached relink
program=$(host linkinfo "$LINK")
nolink=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept "$LINK=side" "$ROOT/nothing-link=side")
nostatus=$?
between=$(host linkinfo "$LINK")
lacks=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept "$LINK=side" "$LINK=nothing")
lackstatus=$?
running=$(host linkinfo "$LINK")
unnamed=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept,nothing "$LINK=side")
unnamedstatus=$?
after=$(host linkinfo "$LINK")
nolinkinfo=$(host linkinfo "$ROOT/nothing-link")
linkinfostatus=$?
noopenmap=$(host openmap "$ROOT/nothing" 0)
nolookup=$(host openmap "$ROOT/kept" 4)
misused=$(host misuse "$LINK" "$ROOT/kept")
nodetach=$(host detach "$ROOT/nothing-link")
nodetachstatus=$?
mapdetach=$(host detach "$ROOT/kept")
mapdetachstatus=$?
dropped=$(host dropped "$LINK" "$ROOT/kept" "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept)
starved=$(host starved "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" kept)
detached
wrong=$(
	[ "$nostatus" -eq 1 ] && [ "$nolink" = "update: couldn't open $ROOT/nothing-link: No such file or directory" ] ||
		echo "the update exited $nostatus: $nolink"
	[ "$between" = "$program" ] || echo "the refused list changed the link from '$program' to '$between'")
luaebpf_case "a list whose pin holds no link is refused before any link is updated" printf %s "$wrong"

wrong=$(
	[ "$lackstatus" -eq 1 ] && [ "$lacks" = "update: the object has no nothing" ] ||
		echo "the update exited $lackstatus: $lacks"
	[ "$running" = "$between" ] || echo "the refused list changed the link from '$between' to '$running'")
luaebpf_case "a list whose program the object lacks is refused before any link is updated" printf %s "$wrong"

wrong=$(
	[ "$unnamedstatus" -eq 1 ] && [ "$unnamed" = "load: the object has no map nothing" ] ||
		echo "the load exited $unnamedstatus: $unnamed"
	[ "$after" = "$running" ] || echo "the refused load changed the link from '$running' to '$after'")
luaebpf_case "a load naming a map the object lacks is refused before any link is updated" printf %s "$wrong"

wrong=$(
	[ "$linkinfostatus" -eq 1 ] &&
		[ "$nolinkinfo" = "read: couldn't open $ROOT/nothing-link: No such file or directory" ] ||
		echo "openlink exited $linkinfostatus: $nolinkinfo"
	[ "$noopenmap" = "- couldn't open $ROOT/nothing: No such file or directory 2" ] ||
		echo "openmap answered '$noopenmap'"
	[ "$nolookup" = "- No such file or directory" ] || echo "a lookup past the entries answered '$nolookup'")
luaebpf_case "openlink and openmap of a path that pins nothing answer nil and a message" printf %s "$wrong"

wrong=$([ "$misused" = "closed
luaebpf.loader.program expected, got luaebpf.loader.link
luaebpf.loader.program expected, got number
luaebpf.loader.link expected, got luaebpf.loader.program
luaebpf.loader.program expected, got luaebpf.loader.link
closed
closed
luaebpf.loader.program expected, got luaebpf.loader.map
luaebpf.loader.map expected, got luaebpf.loader.link
closed
closed" ] || echo "the calls raised '$misused'")
luaebpf_case "a call given a link, a program or a map that is closed, or not one, raises" printf %s "$wrong"

wrong=$(
	[ "$nodetachstatus" -eq 1 ] &&
		[ "$nodetach" = "detach: couldn't open $ROOT/nothing-link: No such file or directory" ] ||
		echo "the detach of a path that pins nothing exited $nodetachstatus: $nodetach"
	[ "$mapdetachstatus" -eq 1 ] && [ "$mapdetach" = "detach: couldn't detach $ROOT/kept: Invalid argument" ] ||
		echo "the detach of a map's pin exited $mapdetachstatus: $mapdetach")
luaebpf_case "a detach of a path that pins nothing, or of a map's pin, answers nil and a message" printf %s "$wrong"

wrong=$([ "$dropped" = "3 0" ] ||
	echo "a link, a map and a program dropped open held '$dropped' descriptors, before and after a collection")
luaebpf_case "a link, a map and a program dropped open are closed by the collector" printf %s "$wrong"

wrong=$([ "$starved" = "- couldn't open side: Too many open files" ] ||
	echo "programs answered '$starved' with no descriptor left")
luaebpf_case "programs answers nil and a message where no descriptor is left for a program" printf %s "$wrong"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

