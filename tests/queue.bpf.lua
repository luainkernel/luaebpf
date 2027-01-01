--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the queue case (see queue.sh).

local corpus = require("tests_luaebpf.corpus")
local event  = require("tests_luaebpf.event")
local map    = require("bpf.map")
local struct = require("crater.struct")
local xdp    = require("bpf.xdp")
local action = require("linux.xdp").action

local STREAM  <const> = event.STREAM
local PORT    <const> = event.PORT
local NUMBER  <const> = 14 -- where a frame carries its number, past the Ethernet header
local ENTRIES <const> = 3  -- what the queue nothing reads holds
local EXCESS  <const> = 2  -- the frames past them
local WORD    <const> = 32 -- past the four bytes a value packs
local VALUE   <const> = "I4"
local COUNT   <const> = "I8"

local ones = struct{size = 24, fields = {
	{name = "first", offset = 0, size = 8, signed = true},
	{name = "second", offset = 8, size = 8, signed = true},
	{name = "third", offset = 16, size = 8, signed = true},
}}

local events = map.queue("events", {value = event.codec, entries = STREAM + 1})
local filled = map.queue("filled", {value = ones, entries = 1})
local unread = map.queue("unread", {value = VALUE, entries = ENTRIES})
local wides  = map.queue("wides", {value = VALUE, entries = ENTRIES})
local tables = map.queue("tables", {value = event.codec, entries = ENTRIES})
local drops  = map.array("drops", {key = "I4", value = COUNT, entries = 1})

-- the record of the frame's number, over the bytes the push before it left all ones below the frame,
-- which the padding and the bitfield read back unless zeroed
local function numbered(ctx)
	local packet = ctx:packet()
	local number = packet:getuint32(NUMBER)
	filled:push({first = -1, second = -1, third = -1})
	local record = {stamp = -number, delta = -number, port = PORT | number, number = number}
	record.kind = number
	if events:push(record) then
		return action.PASS
	end
	return action.DROP
end

-- TX where the number is queued, and PASS where it is dropped, which it counts
local function counted(ctx)
	local packet = ctx:packet()
	local number = packet:getuint32(NUMBER)
	local queued = unread:push(number)
	if not queued then
		drops[0] = (drops[0] or 0) + 1
		return action.PASS
	end
	return action.TX
end

-- a value past the four bytes its spec packs, whose low four are the frame's number
local function wide(ctx)
	local packet = ctx:packet()
	local number = packet:getuint32(NUMBER)
	wides:push(number << WORD | number)
	return action.PASS
end

-- the same value, given to the four-byte field of a record
local function widefield(ctx)
	local packet = ctx:packet()
	local number = packet:getuint32(NUMBER)
	tables:push({number = number << WORD | number, port = PORT, delta = 0, stamp = 0, kind = 0})
	return action.PASS
end

xdp.program(numbered, {name = "numbered", default = action.PASS})
xdp.program(counted, {name = "counted", default = action.PASS})
xdp.program(wide, {name = "wide", default = action.PASS})
xdp.program(widefield, {name = "widefield", default = action.PASS})

local ETHER <const> = ("\0"):rep(12) .. "\x88\xb5" -- ETH_P_802_EX1, no protocol of the host's

for number = 1, ENTRIES + EXCESS do
	corpus.context("frame" .. number, "xdp_md", {ingress_ifindex = 1, rx_queue_index = 0},
		ETHER .. string.pack("=I4", number))
end

local out = assert(io.open("rows.txt", "w"))
for number = 1, STREAM do
	out:write("stream\tframe", number, "\n")
end
out:write("ones\t", corpus.bytes(ones:pack(-1, -1, -1), "%02x"), "\n")
out:write("record\t", corpus.bytes(event.codec:pack(1, PORT | 1, -1, -1, 1), "%02x"), "\n")
for number = 1, ENTRIES + EXCESS do
	out:write("overrun\tframe", number, "\t", number <= ENTRIES and action.TX or action.PASS, "\n")
end
for number = 1, ENTRIES do
	out:write("held\t", corpus.bytes(string.pack(VALUE, number), "%02x"), "\n")
end
out:write("drops\t", corpus.bytes(string.pack(COUNT, EXCESS), "%02x"), "\n")
out:close()

