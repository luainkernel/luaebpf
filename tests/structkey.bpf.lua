--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the structkey case (see structkey.sh).

local corpus  = require("tests_luaebpf.corpus")
local map     = require("bpf.map")
local struct  = require("crater.struct")
local vmlinux = require("bpf.vmlinux")
local xdp     = require("bpf.xdp")
local action  = require("linux.xdp").action

local HIT      <const> = 7
local MISS     <const> = 9
local STORED   <const> = 5
local VALUE    <const> = "I4"
local ENTRIES  <const> = 16
local PREFIX   <const> = 128 -- the bits of an IPv6 address
local BYTESPAN <const> = 256 -- past the bytes an unsigned byte holds
local SIGNSPAN <const> = 128 -- past the bytes a signed byte holds, from a byte of the frame
local OTHER    <const> = 0xee -- the byte a frame that differs in one field carries there
local UDP      <const> = 17

-- where the fields of a key sit in the frames below: an Ethernet header, then IPv4 or IPv6, then TCP
local PROTO4 <const> = 23
local SADDR4 <const> = 26
local DADDR4 <const> = 30
local TCP4   <const> = 34
local PROTO6 <const> = 20
local SADDR6 <const> = 22
local DADDR6 <const> = 38
local TCP6   <const> = 54
local HALF   <const> = 8 -- an IPv6 address is two halves of eight bytes

local tcphdr = struct(vmlinux.layout("tcphdr"))

-- the IPv4 five-tuple as a C struct lays it out, its last three bytes the padding codec:pack writes as
-- zero: the addresses, read in the kernel's order, kept big-endian, which swaps four bytes, and the
-- ports, which a view reads most significant byte first, kept big-endian, as on the wire
local tuple4 = struct{size = 16, fields = {
	{name = "saddr", offset = 0, size = 4, signed = false, bigendian = true},
	{name = "daddr", offset = 4, size = 4, signed = false, bigendian = true},
	{name = "sport", offset = 8, size = 2, signed = false, bigendian = true},
	{name = "dport", offset = 10, size = 2, signed = false, bigendian = true},
	{name = "proto", offset = 12, size = 1, signed = false},
}}

-- the IPv6 five-tuple in 37 bytes, each address two signed halves of eight bytes, the source's kept
-- big-endian and the destination's in the kernel's order
local tuple6 = struct{size = 37, fields = {
	{name = "shi", offset = 0, size = 8, signed = true, bigendian = true},
	{name = "slo", offset = 8, size = 8, signed = true, bigendian = true},
	{name = "dhi", offset = 16, size = 8, signed = true},
	{name = "dlo", offset = 24, size = 8, signed = true},
	{name = "sport", offset = 32, size = 2, signed = false, bigendian = true},
	{name = "dport", offset = 34, size = 2, signed = false, bigendian = true},
	{name = "proto", offset = 36, size = 1, signed = false},
}}

-- the key of a prefix map: a four-byte length, then the address, whose halves sit at offsets four and
-- twelve, aligned to four bytes and not to their eight
local prefix = struct{size = 20, fields = {
	{name = "len", offset = 0, size = 4, signed = false},
	{name = "hi", offset = 4, size = 8, signed = true},
	{name = "lo", offset = 12, size = 8, signed = true},
}}

-- sixteen bytes a program gives all ones before it packs the IPv4 tuple in the same bytes below the
-- frame, whose padding then reads those ones back unless the tuple's packing zeroes it
local ones = struct{size = 16, fields = {
	{name = "hi", offset = 0, size = 8, signed = true},
	{name = "lo", offset = 8, size = 8, signed = true},
}}

-- a signed byte and an unsigned one, which a field the program computes passes
local narrow = struct{size = 2, fields = {
	{name = "s", offset = 0, size = 1, signed = true},
	{name = "u", offset = 1, size = 1, signed = false},
}}

local flows4   = map.hash("flows4", {key = tuple4, value = VALUE, entries = ENTRIES})
local flows6   = map.lru_hash("flows6", {key = tuple6, value = VALUE, entries = ENTRIES})
local prefixes = map.hash("prefixes", {key = prefix, value = VALUE, entries = ENTRIES})
local written4 = map.hash("written4", {key = tuple4, value = VALUE, entries = ENTRIES})
local written6 = map.lru_hash("written6", {key = tuple6, value = VALUE, entries = ENTRIES})
local narrows  = map.hash("narrows", {key = narrow, value = VALUE, entries = ENTRIES})
local filled   = map.hash("filled", {key = ones, value = VALUE, entries = ENTRIES})

-- the IPv4 key built a field at a time after its constructor, the ports through a view
local function lookup4(keep)
	return function(ctx)
		local packet = ctx:packet()
		filled[{hi = -1, lo = -1}] = nil
		local tcp = tcphdr:view(packet, TCP4)
		local key = {saddr = packet:getuint32(SADDR4), daddr = packet:getuint32(DADDR4)}
		key.sport = tcp.source
		key.dport = tcp.dest
		key.proto = packet:getbyte(PROTO4)
		local value = flows4[key]
		if value then
			keep(value)
			return
		end
		keep(MISS)
	end
end

-- the IPv6 key given whole in the constructor that indexes the map
local function lookup6(keep)
	return function(ctx)
		local packet = ctx:packet()
		local tcp = tcphdr:view(packet, TCP6)
		local value = flows6[{shi = packet:getint64(SADDR6), slo = packet:getint64(SADDR6 + HALF),
			dhi = packet:getint64(DADDR6), dlo = packet:getint64(DADDR6 + HALF), sport = tcp.source, dport = tcp.dest,
			proto = packet:getbyte(PROTO6)}]
		if value then
			keep(value)
			return
		end
		keep(MISS)
	end
end

local function lookupprefix(keep)
	return function(ctx)
		local packet = ctx:packet()
		local value = prefixes[{len = PREFIX, hi = packet:getint64(SADDR6), lo = packet:getint64(SADDR6 + HALF)}]
		if value then
			keep(value)
			return
		end
		keep(MISS)
	end
end

local function update4(ctx)
	local packet = ctx:packet()
	local tcp = tcphdr:view(packet, TCP4)
	written4[{saddr = packet:getuint32(SADDR4), daddr = packet:getuint32(DADDR4), sport = tcp.source, dport = tcp.dest,
		proto = packet:getbyte(PROTO4)}] = STORED
	return action.PASS
end

local function delete4(ctx)
	local packet = ctx:packet()
	local tcp = tcphdr:view(packet, TCP4)
	written4[{saddr = packet:getuint32(SADDR4), daddr = packet:getuint32(DADDR4), sport = tcp.source, dport = tcp.dest,
		proto = packet:getbyte(PROTO4)}] = nil
	return action.PASS
end

local function update6(ctx)
	local packet = ctx:packet()
	local tcp = tcphdr:view(packet, TCP6)
	written6[{shi = packet:getint64(SADDR6), slo = packet:getint64(SADDR6 + HALF), dhi = packet:getint64(DADDR6),
		dlo = packet:getint64(DADDR6 + HALF), sport = tcp.source, dport = tcp.dest,
		proto = packet:getbyte(PROTO6)}] = STORED
	return action.PASS
end

local function delete6(ctx)
	local packet = ctx:packet()
	local tcp = tcphdr:view(packet, TCP6)
	written6[{shi = packet:getint64(SADDR6), slo = packet:getint64(SADDR6 + HALF), dhi = packet:getint64(DADDR6),
		dlo = packet:getint64(DADDR6 + HALF), sport = tcp.source, dport = tcp.dest,
		proto = packet:getbyte(PROTO6)}] = nil
	return action.PASS
end

-- a field past its width and sign, where the kernel's bpf.map raises in string.pack
local function wide(ctx)
	local packet = ctx:packet()
	narrows[{s = 0, u = packet:getbyte(PROTO4) + BYTESPAN}] = STORED
	return action.PASS
end

local function signed(ctx)
	local packet = ctx:packet()
	narrows[{s = packet:getbyte(PROTO4) + SIGNSPAN, u = 0}] = STORED
	return action.PASS
end

corpus.program(xdp.program, {name = "lookup4", default = action.PASS}, lookup4)
corpus.program(xdp.program, {name = "lookup6", default = action.PASS}, lookup6)
corpus.program(xdp.program, {name = "lookupprefix", default = action.PASS}, lookupprefix)
corpus.close()
xdp.program(update4, {name = "update4", default = action.PASS})
xdp.program(delete4, {name = "delete4", default = action.PASS})
xdp.program(update6, {name = "update6", default = action.PASS})
xdp.program(delete6, {name = "delete6", default = action.PASS})
xdp.program(wide, {name = "wide", default = action.PASS})
xdp.program(signed, {name = "signed", default = action.PASS})

local ETH  <const> = "\x00\x11\x22\x33\x44\x55\xf0\xee\xdd\xcc\xbb\xaa"
local IP4  <const> = "\x08\x00\x45\x00\x00\x28\x00\x01\x40\x00\x40\x06\x00\x00"
	.. "\x0a\x00\x00\x01\x0a\x00\x00\x02"
local NET6 <const> = "\x20\x01\x0d\xb8" .. ("\0"):rep(11)
local IP6  <const> = "\x86\xdd\x60\x00\x00\x00\x00\x14\x06\x40" .. NET6 .. "\x01" .. NET6 .. "\x02"
local TCP  <const> = "\xc0\xde\x01\xbb" .. ("\0"):rep(8) .. "\x50\x02\xff\xff" .. ("\0"):rep(4)

-- an IPv4 TCP SYN and an IPv6 one, from 10.0.0.1 and 2001:db8::1 port 49374 to 10.0.0.2 and
-- 2001:db8::2 port 443
local frame4 = ETH .. IP4 .. TCP
local frame6 = ETH .. IP6 .. TCP

-- the frame with one byte of one field changed, so the tuple differs in that field alone
local function vary(frame, at, byte)
	return frame:sub(1, at) .. string.char(byte) .. frame:sub(at + 2)
end

-- each field of a key, the byte of the frame a variant changes in it, and what it puts there
local variants4 = {
	{"saddr", SADDR4 + 3, OTHER}, {"daddr", DADDR4 + 3, OTHER}, {"sport", TCP4 + 1, OTHER},
	{"dport", TCP4 + 3, OTHER}, {"proto", PROTO4, UDP},
}
local variants6 = {
	{"shi", SADDR6, OTHER}, {"slo", SADDR6 + HALF + 7, OTHER}, {"dhi", DADDR6, OTHER},
	{"dlo", DADDR6 + HALF + 7, OTHER}, {"sport", TCP6 + 1, OTHER}, {"dport", TCP6 + 3, OTHER},
	{"proto", PROTO6, UDP},
}

-- what a writer on the host reads of each frame, through the twin of the kernel's data object and
-- the same view, as the program reads it
local function tuple4of(frame)
	local data = corpus.data(frame)
	local tcp = tcphdr:view(data, TCP4)
	return {saddr = data:getuint32(SADDR4), daddr = data:getuint32(DADDR4), sport = tcp.source, dport = tcp.dest,
		proto = data:getbyte(PROTO4)}
end

local function tuple6of(frame)
	local data = corpus.data(frame)
	local tcp = tcphdr:view(data, TCP6)
	return {shi = data:getint64(SADDR6), slo = data:getint64(SADDR6 + HALF), dhi = data:getint64(DADDR6),
		dlo = data:getint64(DADDR6 + HALF), sport = tcp.source, dport = tcp.dest, proto = data:getbyte(PROTO6)}
end

local function prefixof(frame)
	local data = corpus.data(frame)
	return {len = PREFIX, hi = data:getint64(SADDR6), lo = data:getint64(SADDR6 + HALF)}
end

-- the bytes the kernel's bpf.map keys an entry by, as its record:encode packs a table of the fields
local function encode(codec, fields)
	local values = {}
	for i, field in ipairs(codec.fields) do
		values[i] = fields[field.name]
	end
	return codec:pack(table.unpack(values, 1, #codec.fields))
end

local out = assert(io.open("rows.txt", "w"))

local stored = corpus.bytes(string.pack(VALUE, STORED), "%02x")
local hit = corpus.bytes(string.pack(VALUE, HIT))
local key4 = corpus.bytes(encode(tuple4, tuple4of(frame4)))
local key6 = corpus.bytes(encode(tuple6, tuple6of(frame6)))

corpus.loopback("tcp4", frame4)
corpus.loopback("tcp6", frame6)
corpus.row(out, "seed", "flows4", key4, hit)
corpus.row(out, "seed", "flows6", key6, hit)
corpus.row(out, "seed", "prefixes", corpus.bytes(encode(prefix, prefixof(frame6))), hit)
corpus.row(out, "expect", "ipv4", "lookup4", "tcp4", HIT)
corpus.row(out, "expect", "ipv6", "lookup6", "tcp6", HIT)
corpus.row(out, "expect", "prefix", "lookupprefix", "tcp6", HIT)
for _, variant in ipairs(variants4) do
	local name = "tcp4" .. variant[1]
	corpus.loopback(name, vary(frame4, variant[2], variant[3]))
	corpus.row(out, "expect", "ipv4", "lookup4", name, MISS)
end
for _, variant in ipairs(variants6) do
	local name = "tcp6" .. variant[1]
	corpus.loopback(name, vary(frame6, variant[2], variant[3]))
	corpus.row(out, "expect", "ipv6", "lookup6", name, MISS)
end
corpus.row(out, "expect", "prefix", "lookupprefix", "tcp6shi", MISS)
corpus.row(out, "expect", "prefix", "lookupprefix", "tcp6slo", MISS)
corpus.row(out, "wrote", "update", "update4", "tcp4", "written4", key4, stored)
corpus.row(out, "wrote", "update", "update6", "tcp6", "written6", key6, stored)
corpus.row(out, "wrote", "delete", "delete4", "tcp4", "written4", key4, "absent")
corpus.row(out, "wrote", "delete", "delete6", "tcp6", "written6", key6, "absent")
out:close()

