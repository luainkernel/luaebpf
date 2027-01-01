--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the lpm case (see lpm.sh).

local corpus  = require("tests_luaebpf.corpus")
local lpmkey  = require("tests_luaebpf.lpmkey")
local map     = require("bpf.map")
local struct  = require("crater.struct")
local xdp     = require("bpf.xdp")
local action  = require("linux.xdp").action
local eth     = require("linux.eth")

local VALUE   <const> = lpmkey.VALUE
local SHORT   <const> = 1 -- what the shorter of two nested prefixes holds
local LONG    <const> = 2 -- and the longer
local STORED  <const> = 7
local MISS    <const> = 0
local ENTRIES <const> = 16
local BITS4   <const> = 32
local BITS6   <const> = 128
local WORD    <const> = 64 -- the bits of the integer that holds half of an IPv6 address
local SADDR4  <const> = eth.HLEN + 12 -- the source address of an IPv4 header and of an IPv6 one
local SADDR6  <const> = eth.HLEN + 8
local NET4    <const> = 24 -- the bits of the prefix a program adds or deletes, which the longer of the nested two has
local NET6    <const> = 48
local FIRST   <const> = 0x0a000000 -- the networks a map of one entry is given, 10.0.0.0/8 and 11.0.0.0/8
local SECOND  <const> = 0x0b000000
local OCTET   <const> = 8 -- the bits of each

local SCALE  <const> = 100000 -- the prefixes of each family
local SAMPLE <const> = 16     -- the addresses inside them the case looks up, and as many outside
local NESTED <const> = 4      -- the prefixes cut from one address
local STRIDE <const> = 23     -- between the lengths of two prefixes in a row, coprime to the lengths of a family
local SPREAD <const> = 0x9e3779b97f4a7c15 -- 2^64 over the golden ratio, whose multiples scatter in the high bits

local address4 = struct{size = 4, fields = {{name = "addr", offset = 0, size = 4, signed = false, bigendian = true}}}
local address6 = struct{size = 16, fields = {
	{name = "hi", offset = 0, size = 8, signed = true, bigendian = true},
	{name = "lo", offset = 8, size = 8, signed = true, bigendian = true},
}}

-- a key of a length and an address no field names, which only the key's size tells the kernel of
local function bare(size)
	return struct{size = size, fields = {{name = "len", offset = 0, size = 4, signed = false}}}
end

local networks4 = map.lpm_trie("networks4", {key = lpmkey.ipv4, value = VALUE, entries = ENTRIES})
local networks6 = map.lpm_trie("networks6", {key = lpmkey.ipv6, value = VALUE, entries = ENTRIES})
local written4  = map.lpm_trie("written4", {key = lpmkey.ipv4, value = VALUE, entries = ENTRIES})
local written6  = map.lpm_trie("written6", {key = lpmkey.ipv6, value = VALUE, entries = ENTRIES})
local routes4   = map.lpm_trie("routes4", {key = lpmkey.ipv4, value = VALUE, entries = SCALE})
local routes6   = map.lpm_trie("routes6", {key = lpmkey.ipv6, value = VALUE, entries = SCALE})
local single    = map.lpm_trie("single", {key = lpmkey.ipv4, value = VALUE, entries = 1})
map.lpm_trie("shortest", {key = bare(5), value = VALUE, entries = 1})
map.lpm_trie("longest", {key = bare(260), value = VALUE, entries = 1})

-- the value of the longest prefix of the map that holds the packet's source address
local function nearest4(keep, networks)
	return function(ctx)
		local packet = ctx:packet()
		local source = address4:view(packet, SADDR4)
		keep(networks[{len = BITS4, addr = source.addr}] or MISS)
	end
end

local function nearest6(keep, networks)
	return function(ctx)
		local packet = ctx:packet()
		local source = address6:view(packet, SADDR6)
		keep(networks[{len = BITS6, hi = source.hi, lo = source.lo}] or MISS)
	end
end

local function add4(ctx)
	local packet = ctx:packet()
	local source = address4:view(packet, SADDR4)
	written4[{len = NET4, addr = source.addr}] = STORED
	return action.PASS
end

local function add6(ctx)
	local packet = ctx:packet()
	local source = address6:view(packet, SADDR6)
	written6[{len = NET6, hi = source.hi, lo = source.lo}] = STORED
	return action.PASS
end

local function delete4(ctx)
	local packet = ctx:packet()
	local source = address4:view(packet, SADDR4)
	networks4[{len = NET4, addr = source.addr}] = nil
	return action.PASS
end

local function delete6(ctx)
	local packet = ctx:packet()
	local source = address6:view(packet, SADDR6)
	networks6[{len = NET6, hi = source.hi, lo = source.lo}] = nil
	return action.PASS
end

local function toolong(_)
	single[{len = BITS4 + 1, addr = 0}] = STORED
	return action.PASS
end

local function overfull(_)
	single[{len = OCTET, addr = FIRST}] = STORED
	single[{len = OCTET, addr = SECOND}] = STORED
	return action.PASS
end

corpus.program(xdp.program, {name = "nearest4", default = action.PASS}, nearest4, networks4)
corpus.program(xdp.program, {name = "nearest6", default = action.PASS}, nearest6, networks6)
corpus.program(xdp.program, {name = "route4", default = action.PASS}, nearest4, routes4)
corpus.program(xdp.program, {name = "route6", default = action.PASS}, nearest6, routes6)
corpus.close()
xdp.program(add4, {name = "add4", default = action.PASS})
xdp.program(add6, {name = "add6", default = action.PASS})
xdp.program(delete4, {name = "delete4", default = action.PASS})
xdp.program(delete6, {name = "delete6", default = action.PASS})
xdp.program(toolong, {name = "toolong", default = action.PASS})
xdp.program(overfull, {name = "overfull", default = action.PASS})

local out = assert(io.open("rows.txt", "w"))

local function stored(value)
	return corpus.bytes(string.pack(VALUE, value), "%02x")
end

local function seed(value)
	return corpus.bytes(string.pack(VALUE, value))
end

local ETH <const> = "\x00\x11\x22\x33\x44\x55\xf0\xee\xdd\xcc\xbb\xaa"
local IP4 <const> = ETH .. "\x08\x00\x45\x00\x00\x14\x00\x01\x40\x00\x40\x11\x00\x00"
local IP6 <const> = ETH .. "\x86\xdd\x60\x00\x00\x00\x00\x00\x3b\x40"

-- an address is two integers from here on, an IPv4 one the high half of the first
local function key4(len, hi)
	return lpmkey.ipv4:pack(len, hi >> BITS4)
end

local function key6(len, hi, lo)
	return lpmkey.ipv6:pack(len, hi, lo)
end

local function frame4(hi)
	return IP4 .. string.pack(">I4", hi >> BITS4) .. "\x0a\x00\x00\x02"
end

local function frame6(hi, lo)
	return IP6 .. string.pack(">i8i8", hi, lo) .. ("\0"):rep(16)
end

local function scatter4(number)
	return number * SPREAD & -1 << BITS4, 0
end

-- 2001:db8::/32, its other 96 bits scattered
local function scatter6(number)
	return 0x20010db8 << BITS4 | number * SPREAD >> BITS4, ~number * SPREAD
end

-- the bits past the first `len` of an address
local function host(len)
	return -1 >> len, len > WORD and -1 >> len - WORD or -1
end

local function prefix(len, hi, lo)
	local hihost, lohost = host(len)
	return string.pack("I1i8i8", len, hi & ~hihost, lo & ~lohost)
end

-- the oracle: the value under the longest prefix that holds an address, each length tried in turn
local function answer(held, family, hi, lo)
	for len = family.bits, family.shortest, -1 do
		local value = held[prefix(len, hi, lo)]
		if value ~= nil then
			return value
		end
	end
	return MISS
end

-- the address given with one of its first `len` bits flipped, the last one that takes it out of every prefix
local function outside(held, family, len, hi, lo)
	for bit = len, 1, -1 do
		local farhi, farlo = hi ~ 1 << WORD - bit, lo ~ 1 << BITS6 - bit
		if answer(held, family, farhi, farlo) == MISS then
			return farhi, farlo
		end
	end
	error("every address a bit away from a prefix is in another")
end

local function look(family, held, name, hi, lo)
	corpus.loopback(name, family.frame(hi, lo))
	corpus.row(out, "expect", family.route, family.route, name, answer(held, family, hi, lo))
end

-- the last address of a prefix, and one outside every prefix
local function sample(family, held, picked)
	for i, pick in ipairs(picked) do
		local hihost, lohost = host(pick.len)
		look(family, held, family.route .. "in" .. i, pick.hi | hihost, pick.lo | lohost)
		look(family, held, family.route .. "out" .. i, outside(held, family, pick.len, pick.hi, pick.lo))
	end
end

-- a prefix of a family by its number, which another number's may equal
local function cut(family, number)
	local hi, lo = family.scatter(number // NESTED)
	return family.shortest + number * STRIDE % (family.bits - family.shortest + 1), hi, lo
end

-- one prefix, unless it is held already, in the arguments of a `bpftool map update`, its value its number
local function add(family, routes, len, hi, lo)
	local key = prefix(len, hi, lo)
	if routes.held[key] ~= nil then
		return
	end
	local count = routes.count + 1
	routes.count, routes.held[key] = count, count
	routes.batch:write("key ", corpus.bytes(family.key(len, hi, lo)), " value ", seed(count), "\n")
	if count % (SCALE // SAMPLE) == 0 then
		table.insert(routes.picked, {len = len, hi = hi, lo = lo})
	end
end

-- SCALE prefixes of the family, one more, shorter than each of them, and the sample
local function scale(family)
	local batch, number = assert(io.open(family.route .. ".txt", "w")), 0
	local routes = {held = {}, picked = {}, count = 0, batch = batch}
	while routes.count < SCALE do
		add(family, routes, cut(family, number))
		number = number + 1
	end
	batch:close()
	corpus.row(out, "spare", family.route, corpus.bytes(family.key(family.shortest - 1, 0, 0)), seed(STORED))
	sample(family, routes.held, routes.picked)
end

-- a family's two nested prefixes, an address under both, one under the shorter alone and one under none,
-- which the kernel script's prefix holds, and one in `long` whose next bit is not that of `both`, which a
-- longer prefix written from `both` would not hold; `shortest` is the least length of its SCALE prefixes
local families = {
	{name = "4", route = "route4", bits = BITS4, shortest = 16, key = key4, frame = frame4, scatter = scatter4,
		short = {16, 192 << 56, 0}, long = {NET4, 0xc0000200 << 32, 0},
		both = {0xc0000201 << 32, 0}, shorter = {0xc0000301 << 32, 0}, none = {0xc6336401 << 32, 0},
		beside = {0xc00002fe << 32, 0}},
	{name = "6", route = "route6", bits = BITS6, shortest = 48, key = key6, frame = frame6, scatter = scatter6,
		short = {32, 0x20010db800000000, 0}, long = {NET6, 0x20010db800010000, 0},
		both = {0x20010db800010000, 1}, shorter = {0x20010db800020000, 1}, none = {0x20010db900000000, 1},
		beside = {0x20010db80001ffff, -1}},
}

-- the frame of one of the family's addresses, and what its lookup owes
local function expect(family, group, where, value)
	local name = where .. family.name
	corpus.loopback(name, family.frame(table.unpack(family[where])))
	corpus.row(out, "expect", group, "nearest" .. family.name, name, value)
end

for _, family in ipairs(families) do
	local networks, beside = "networks" .. family.name, corpus.bytes(family.key(family.bits, table.unpack(family.beside)))
	corpus.row(out, "seed", networks, corpus.bytes(family.key(table.unpack(family.short))), seed(SHORT))
	corpus.row(out, "seed", networks, corpus.bytes(family.key(table.unpack(family.long))), seed(LONG))
	expect(family, "ipv" .. family.name, "both", LONG)
	expect(family, "ipv" .. family.name, "shorter", SHORT)
	expect(family, "ipv" .. family.name, "none", MISS)
	expect(family, "added", "none", lpmkey.ADDED)
	expect(family, "removed", "none", MISS)
	corpus.row(out, "wrote", "add", "add" .. family.name, "both" .. family.name, "written" .. family.name, beside,
		stored(STORED))
	corpus.row(out, "wrote", "delete", "delete" .. family.name, "both" .. family.name, networks, beside, stored(SHORT))
	scale(family)
end
local first, second = lpmkey.ipv4:pack(OCTET, FIRST), lpmkey.ipv4:pack(OCTET, SECOND)
corpus.row(out, "wrote", "refused", "toolong", "both4", "single", corpus.bytes(lpmkey.ipv4:pack(BITS4, 0)), "absent")
corpus.row(out, "wrote", "refused", "overfull", "both4", "single", corpus.bytes(first), stored(STORED))
corpus.row(out, "wrote", "refused", "overfull", "both4", "single", corpus.bytes(second), "absent")
out:close()

