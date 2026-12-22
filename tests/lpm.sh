#!/bin/bash
#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Tests the longest-prefix-match map a program file declares, `map.lpm_trie`, keyed by a struct codec of
# a prefix length and an IPv4 or an IPv6 address.
#   - `bpftool prog loadall ... pinmaps` creates each map, of keys of 5 and of 260 bytes among them, and
#     pins it as a trie with BPF_F_NO_PREALLOC, without which the kernel creates none
#   - for IPv4 and for IPv6, two nested prefixes seeded under the bytes the codec packs: a program finds
#     the longer one's value for a source address under both, the shorter one's for an address under it
#     alone, and nothing for an address under none
#   - 100,000 prefixes of each family, /16 to /32 and /48 to /128, four cut from each of 25,000 addresses,
#     loaded by one `bpftool batch` in a map of as many entries, which then refuses one more: for the last
#     address of 16 of them, and for 16 addresses one bit away that none holds, a program finds what the
#     program file's body answers by trying each length in turn. That a lookup's cost does not grow with
#     their number is read in the kernel's walk, and measured by no case
#   - a prefix the program adds holds another address of its network, read by the shell; one it deletes
#     leaves the shorter to answer for that address, and deleted again, absent, does not stop the program
#   - an update with a length past the address's bits, and one of a second prefix in a map of one entry,
#     return XDP_ABORTED, and the map keeps what it held
#   - a kernel script opens each pinned trie with the kernel's `bpf.map.lpm_trie` and the same codec: the
#     program finds the prefix its first run adds, and not once the second removes it
#   - a key spec of one integer, and a codec of 4 and one of 261 bytes, are refused at the constructor's
#     line
#
# Usage: sudo bash tests/lpm.sh

DIR="$(dirname "$(readlink -f "$0")")"

source /usr/local/share/lunatik/tests/lib.sh || exit 1
source "$DIR/common.sh"

trap cleanup EXIT

LUAEBPF_RUNS="lpmscript"

luaebpf_start 13

ABORTED=0 # XDP_ABORTED
PASS=2    # XDP_PASS

# each trie whose pin shows another type, or not its flag
mistyped() {
	local name
	for name in networks4 networks6 routes4 routes6 written4 written6 single shortest longest; do
		bpftool map show pinned "$LUAEBPF_MAPS/$name" | grep -q '^[0-9]*: lpm_trie .* flags 0x1$' ||
			echo "$name is not pinned as a trie with BPF_F_NO_PREALLOC"
	done
}

# scaled <program> <map>: the batch of the program's prefixes loaded in the map, which it fills, and then
# each lookup of the sample
scaled() {
	local key value output
	output=$(sed "s|^|map update pinned $LUAEBPF_MAPS/$2 |" "$LUAEBPF_WORK/$1.txt" | bpftool batch file - 2>&1) ||
		{ echo "the batch failed: $(tail -n 2 <<< "$output")"; return; }
	IFS=$'\t' read -r key value < <(awk -F'\t' -v OFS='\t' -v name="$1" '$1 == "spare" && $2 == name {print $3, $4}' \
		"$LUAEBPF_WORK/rows.txt")
	output=$(bpftool map update pinned "$LUAEBPF_MAPS/$2" key $key value $value 2>&1)
	grep -q "No space left on device" <<< "$output" ||
		echo "$2 took one prefix more than its entries: ${output:-no error}"
	luaebpf_finds "$1"
}

# the deletes, run again once the prefix is gone
absent() {
	local family got
	for family in 4 6; do
		got=$(luaebpf_verdict "delete$family" "both$family")
		[ "$got" = "$PASS" ] || echo "delete$family of an absent prefix returned '$got', not XDP_PASS"
	done
}

# the updates the kernel refuses, and what the map of one entry holds after them
refused() {
	local name
	for name in toolong overfull; do
		[ "$(luaebpf_verdict "$name")" = "$ABORTED" ] || echo "$name did not return XDP_ABORTED"
	done
	luaebpf_writes refused
}

# toggled <group>: a run of the kernel script, then each lookup of the group
toggled() {
	lunatik run tests_luaebpf/lpmscript 2>&1
	lunatik stop tests_luaebpf/lpmscript > /dev/null 2>&1
	luaebpf_finds "$1"
}

output=$(luaebpf_compile lpm) || { comment "$output"; fail "luaebpf: lpm.bpf.lua did not compile"; }
output=$(luaebpf_loadall lpm) || { comment "$output"; fail "luaebpf: the tries did not load"; }
luaebpf_check "each longest-prefix map is created and pinned as a trie with BPF_F_NO_PREALLOC" "$(mistyped)"

luaebpf_seed
luaebpf_check "an IPv4 address finds the longer of two nested prefixes, the shorter alone, or nothing" \
	"$(luaebpf_finds ipv4)"
luaebpf_check "an IPv6 address finds the longer of two nested prefixes, the shorter alone, or nothing" \
	"$(luaebpf_finds ipv6)"
luaebpf_check "an address finds its longest prefix, or nothing, among 100,000 of IPv4" "$(scaled route4 routes4)"
luaebpf_check "an address finds its longest prefix, or nothing, among 100,000 of IPv6" "$(scaled route6 routes6)"
luaebpf_check "a kernel script adds a prefix the program then finds" "$(toggled added)"
luaebpf_check "a kernel script removes a prefix the program then misses" "$(toggled removed)"
luaebpf_check "a prefix the program adds is what the shell reads for another address it holds" \
	"$(luaebpf_writes add)"
luaebpf_check "a prefix the program deletes leaves the shorter one, and deletes again with no error" \
	"$(luaebpf_writes delete; absent)"
luaebpf_check "an update past the address's bits or the map's entries stops the program" "$(refused)"
rm -rf "$LUAEBPF_PINS"

luaebpf_declared integerkey "a longest-prefix-match map is keyed by a struct codec, not an integer" \
	'local networks = map.lpm_trie("networks", {key = "I8", value = "I4", entries = 4})'
for size in 4 261; do
	codec="struct{size = $size, fields = {{name = \"len\", offset = 0, size = 4, signed = false}}}"
	luaebpf_declared "key$size" "a longest-prefix-match map is keyed by 5 to 260 bytes, not $size" \
		"local networks = map.lpm_trie(\"networks\", {key = $codec, value = \"I4\", entries = 4})"
done

check_dmesg
ktap_totals
[ $KTAP_FAIL -eq 0 ]

