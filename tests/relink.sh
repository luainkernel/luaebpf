#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the calls of luaebpf.loader that read what a running script's links and maps are, and the calls
# that replace its programs: pins.load and pins.pin of luaebpf.pins, which keep the maps its root pins and
# pin the ones a new object adds, and links.update of luaebpf.links, which gives its links the new
# object's programs. Each row attaches a program file with `luaebpf run` on the suite's device and drives
# the calls from relink.host.lua; the tcx rows skip where the loader has no tcx.
#   - link:info reads an XDP link's type and the program the device carries
#   - link:info reads the link at XDP and at each tcx hook, its type, its hook and the program the
#     device carries, and programs reads each program's name, type and hook from its section, of a
#     file with a program at each; tcx
#   - chain reads at each tcx hook the program and the link its pin there holds; tcx
#   - map:info of a map a run pinned answers what maps answers of the file that declared it, and maps
#     lists every map of an object, the ones its file declares, the map of the counts, and as internal
#     its data and the lines of its places
#   - a load over a root that pins one of the two maps the object declares pins nothing: the root lists
#     what it listed, the map keeps the entry the shell wrote, and the link runs the program it ran
#   - so does a load over that root of an object the verifier refuses, which answers its log
#   - a map whose pin differs from its declaration in the type, the key, the value, the entries or the
#     flags is refused by that attribute, and a directory in the place of the pin by the message of the
#     open, and the root, the kept map's entry and the link are as they were
#   - an update gives an XDP link the program of the new object, which the device then carries, the
#     link keeping its id, and the program reads the map the load kept, the one the root pins, with
#     its entry
#   - pin then pins the maps that load created, the map the new object adds and the map of the counts
#     and the lines of its places, the ones the new program reads, and not the kept one again
#   - pin over a root that pins the counts of the replaced object answers nil and the message naming that
#     path, which leaves the root as it was and the link on the new program
#   - an update gives the two tcx links the programs of the new object at once, which the device then
#     carries, each link keeping its id and the XDP link its program; tcx
#   - a list whose second link the kernel refuses, an XDP link given a TC program, answers the
#     refusal, and the first link, a tcx one, runs its old program again; tcx
#   - an error raised as the second link's update returns, as an interrupt's is, is answered, and both
#     links run their old programs again, and so does the first link of a refused list whose give-back
#     an error ends; tcx
#   - the refusal of a list whose first link refuses its old program back names that link, which runs
#     the new one; tcx. No kernel refuses it on demand, so the driver stands in for that update
#   - a list whose second pin holds no link, and one whose second program the object lacks, are each
#     refused with its message, and the first link runs the program it ran
#   - adopt of a map under a name the object lacks answers nil and its message
#   - openlink and openmap of a path that pins nothing each answer nil and the message of the open,
#     openmap the error number after it, and map:lookup past a map's entries nil and the reason alone
#   - links.detach of a path that pins nothing answers nil and the message of the open, and of a map's
#     pin, which is no link, nil and the kernel's refusal after the pin's name
#   - a link, a map and the program and the five maps of a loaded object dropped open hold eight
#     descriptors, and none once the collector has run
#   - programs of a loaded object answers nil and a message naming the program where the process has
#     no descriptor left for it, and pins.pin nil and the message of maps, which names the map
#   - a load, an update and a pin each leave no descriptor of their own open, refused ones too, or the
#     driver prints how many they left
#   - a closed link, a closed program, a closed map, a link, a map or an id where a call takes a
#     program, a program where it takes a link and a link where it takes a map each raise, naming what
#     is wrong
#
# Usage: sudo bash tests/relink.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/luaebpf/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

luaebpf_start 23
luaebpf_device || fail "luaebpf: the case could not create $LUAEBPF_DEV"

ROOT="$LUAEBPF_ROOT"
LINK="$ROOT/side-$LUAEBPF_DEV-link"
# what bpftool prints of entry 0 of kept, an I8 array, once written stores 7 there
SEVEN="07 00 00 00 00 00 00 00"
# BPF_MAP_TYPE_ARRAY @ include/uapi/linux/bpf.h, then the sizes, the entries and the flags of kept
# and of added as their program files declare them, and those of the counts, a BPF_MAP_TYPE_PERCPU_ARRAY
# of the one place relinked.bpf.lua stops at
KEPT="2 4 8 4 0"
ADDED="2 4 4 2 0"
COUNTS="6 4 8 1 0"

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
	output=$(host "$command" "$LUAEBPF_WORK/hooks.bpf.o" "$ROOT" "${pins[@]}")
	status=$?
	after=$(hooked)
	detached
	wrong=$(
		[ "$status" -eq 1 ] && [ "$output" = "update: $message" ] || echo "the update exited $status: $output"
		[ "$(changed)" = "$kept" ] || echo "the update left the links '$after', from '$before'")
	luaebpf_case "$title" printf %s "$wrong"
}

# what a load over each pin of the map added answered but its refusal, or nothing: a row holds the
# message, the edit of relinked.bpf.lua, whose array takes no other key, and the pin's attributes
differing() {
	local message edit attributes output status
	while IFS='|' read -r message edit attributes; do
		sed "$edit" "$LUAEBPF_SRC/relinked.bpf.lua" > "$LUAEBPF_WORK/differing.bpf.lua"
		luaebpf_written differing
		# shellcheck disable=SC2086 # the attributes are words
		bpftool map create "$ROOT/added" name added $attributes || echo "bpftool pinned no map of $attributes"
		output=$(host replace "$LUAEBPF_WORK/differing.bpf.o" "$ROOT" "$LINK=side")
		status=$?
		rm -f "$ROOT/added"
		[ "$status" -eq 1 ] && [ "$output" = "load: map added does not match the running one: $message" ] ||
			echo "the load over $attributes exited $status: $output"
	done <<- ROWS
		type is 1 there and 2 in the object||type hash key 4 value 4 entries 2
		key is 8 there and 4 in the object|s/map.array("added"/map.hash("added"/|type hash key 8 value 4 entries 2
		value is 8 there and 4 in the object||type array key 4 value 8 entries 2
		entries is 3 there and 2 in the object||type array key 4 value 4 entries 3
		flags is 1024 there and 0 in the object||type array key 4 value 4 entries 2 flags 1024
	ROWS
	mkdir "$ROOT/added"
	output=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" "$LINK=side")
	status=$?
	rmdir "$ROOT/added"
	[ "$status" -eq 1 ] && [ "$output" = "load: couldn't open $ROOT/added: Permission denied" ] ||
		echo "the load over a directory exited $status: $output"
}

# unchanged <what>: what <what> changed of the root, the entry of kept and the link from $before, $SEVEN and
# $program to $after, $value and $running, or nothing
unchanged() {
	[ "$after" = "$before" ] || echo "$1 changed the root to '$after'"
	[ "$value" = "$SEVEN" ] || echo "$1 left kept '$value'"
	[ "$running" = "$program" ] || echo "$1 changed the link from '$program' to '$running'"
}

# the object the verifier refuses, a packet read past what its program tested
output=$(luaebpf_compile relinked bounds && mv "$LUAEBPF_WORK/relinked.bpf.o" "$LUAEBPF_WORK/unsafe.bpf.o") ||
	{ comment "$output"; fail "luaebpf: relinked.bpf.lua did not compile without its bounds"; }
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
	[ "$grown" = "kept $KEPT
added $ADDED
luaebpf_errors $COUNTS
internal relinked.data
internal .data.luaebpf_errors" ] || echo "maps of relinked.bpf.lua answered '$grown'")
luaebpf_case "map:info of a pinned map answers what maps answers of its file, which lists every map" \
	printf %s "$wrong"

attached relink
written
before=$(ls "$ROOT")
program=$(host linkinfo "$LINK")
output=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT")
status=$?
after=$(ls "$ROOT")
running=$(host linkinfo "$LINK")
value=$(entry)
detached
wrong=$(
	[ "$status" -eq 0 ] && [ -z "$output" ] || echo "the load exited $status: $output"
	unchanged "the load")
luaebpf_case "a load over a root that pins one of two maps pins nothing and leaves the map its entries" \
	printf %s "$wrong"

attached relink
written
before=$(ls "$ROOT")
program=$(host linkinfo "$LINK")
output=$(host replace "$LUAEBPF_WORK/unsafe.bpf.o" "$ROOT" "$LINK=side")
status=$?
after=$(ls "$ROOT")
running=$(host linkinfo "$LINK")
value=$(entry)
detached
wrong=$(
	[ "$status" -eq 1 ] && [[ "$output" == *"load: "*"invalid access to packet"* ]] &&
		[[ "$output" != *"descriptors open"* ]] || echo "the load exited $status: $output"
	unchanged "the refused load")
luaebpf_case "a load the verifier refuses leaves the root, the map it kept and the link as they were" \
	printf %s "$wrong"

attached relink
written
before=$(ls "$ROOT")
program=$(host linkinfo "$LINK")
differs=$(differing 2>&1)
after=$(ls "$ROOT")
running=$(host linkinfo "$LINK")
value=$(entry)
detached
wrong=$(
	[ -z "$differs" ] || echo "$differs"
	unchanged "a refused load")
luaebpf_case "a pin that differs from the map's declaration is refused by the attribute that differs" \
	printf %s "$wrong"

attached relink
written
link=$(pinid link "$LINK")
program=$(host linkinfo "$LINK")
output=$(host pin "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" "$LINK=side")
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
luaebpf_case "an update gives an XDP link the new program, which reads the map the load kept" printf %s "$wrong"

wrong=$(
	[ "$listed" = "added kept luaebpf_errors luaebpf_errors-lines side-$LUAEBPF_DEV-link " ] ||
		echo "pin left the root holding '$listed'"
	[ -n "$added" ] && [ -n "$errors" ] && [[ "$uses" == *",$added,"* ]] && [[ "$uses" == *",$errors,"* ]] ||
		echo "the root pins added, '$added', and luaebpf_errors, '$errors', the new program reading '$uses'")
luaebpf_case "pin pins the maps the load created, the counts and the lines of the places among them" printf %s "$wrong"

attached relinked
before=$(ls "$ROOT")
program=$(host linkinfo "$LINK")
output=$(host pin "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" "$LINK=side")
status=$?
after=$(ls "$ROOT")
running=$(host linkinfo "$LINK")
carried=$(luaebpf_attached)
detached
wrong=$(
	[ "$status" -eq 1 ] && [ "$output" = "pin: couldn't pin $ROOT/luaebpf_errors: File exists" ] ||
		echo "the pin exited $status: $output"
	[ "$after" = "$before" ] || echo "the refused pin changed the root to '$after'"
	[ -n "$carried" ] && [ "$running" = "xdp - $carried" ] && [ "$running" != "$program" ] ||
		echo "the refused pin left the link '$running', from '$program', the device carrying '$carried'")
luaebpf_case "pin at a path that holds a pin is refused by its path, the link on the new program" printf %s "$wrong"

TITLE="an update gives the tcx links the new programs, which the device then carries"
if [ -z "$TCX" ]; then
	ktap_skip "luaebpf: $TITLE (the loader has no tcx)"
else
	attached hooks
	before=$(hooked)
	links="$(pinid link "$ROOT/ingress-$LUAEBPF_DEV-link") $(pinid link "$ROOT/egress-$LUAEBPF_DEV-link")"
	output=$(host replace "$LUAEBPF_WORK/hooks.bpf.o" "$ROOT" "$ROOT/ingress-$LUAEBPF_DEV-link=ingress" \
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
nolink=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" "$LINK=side" "$ROOT/nothing-link=side")
nostatus=$?
between=$(host linkinfo "$LINK")
lacks=$(host replace "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT" "$LINK=side" "$LINK=nothing")
lackstatus=$?
running=$(host linkinfo "$LINK")
unnamed=$(host adopt "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT/kept" nothing)
nolinkinfo=$(host linkinfo "$ROOT/nothing-link")
linkinfostatus=$?
noopenmap=$(host openmap "$ROOT/nothing" 0)
nolookup=$(host openmap "$ROOT/kept" 4)
misused=$(host misuse "$LINK" "$ROOT/kept" "$LUAEBPF_WORK/relinked.bpf.o")
nodetach=$(host detach "$ROOT/nothing-link")
nodetachstatus=$?
mapdetach=$(host detach "$ROOT/kept")
mapdetachstatus=$?
dropped=$(host dropped "$LINK" "$ROOT/kept" "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT")
starved=$(host starved "$LUAEBPF_WORK/relinked.bpf.o" "$ROOT")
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

wrong=$([ "$unnamed" = "- the object has no map nothing" ] || echo "adopt answered '$unnamed'")
luaebpf_case "adopt of a map under a name the object lacks answers nil and a message" printf %s "$wrong"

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
luaebpf.loader.map expected, got luaebpf.loader.link
closed
closed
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

wrong=$([ "$dropped" = "8 0" ] ||
	echo "what was dropped open held '$dropped' descriptors, before and after a collection")
luaebpf_case "a link, a map and a program dropped open are closed by the collector" printf %s "$wrong"

wrong=$([ "$starved" = "- couldn't open side: Too many open files
- couldn't open kept: Too many open files" ] || echo "programs and pin answered '$starved' with no descriptor left")
luaebpf_case "programs and pin answer nil and a message where no descriptor is left" printf %s "$wrong"

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

