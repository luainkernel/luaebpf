--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The code of the checks that end a program: the block each stop of a function takes, which counts the
-- stop at its place and logs the error Lua raises there, and the map the stops of an object count in.
-- @module luaebpf.emit.stops

local insn   = require("luaebpf.insn")
local proto  = require("luaebpf.proto")
local frames = require("luaebpf.emit.frame")

-- a stop's line goes to bpf_trace_printk as this format's argument: before v7.1 the helper prints
-- nothing for a format holding a byte past ASCII, which a file's path may (bpf_bprintf_prepare)
local FORMAT <const> = "%s\0"

-- the window a stop's line is rate limited in, two words of the object's .data, which its programs
-- share: a block names it first, so it heads .data, aligned for its words
local WINDOW <const> = ("\0"):rep(frames.SLOT * 2)
local OPENED <const> = 0           -- the jiffies it opened at
local LOGGED <const> = frames.SLOT -- the lines it logged since

local INDEX <const> = 4 -- the bytes of the index, the u32 an array map takes

local stops = {}

stops.ERRORS = "luaebpf_errors" -- the map a stop counts in, at the index of its place
stops.LINES  = ".data." .. stops.ERRORS -- the section, and so the map, of the line of each place

-- R1 := the window, opened again where more than DEFAULT_RATELIMIT_INTERVAL jiffies passed since it
-- opened, as ___ratelimit opens its own, and the jump to `spent` where it logged its burst already
local function window(frame, func, limit, spent)
	local code, counted = frame.code, frame.code:label()
	code:helper(func.jiffies64)
	code:data(insn.reg.R1, WINDOW)
	code:load(insn.reg.R2, insn.reg.R1, OPENED)
	code:alu(insn.alu.MOV, insn.reg.R3, insn.reg.R0)
	code:alu(insn.alu.SUB, insn.reg.R3, insn.reg.R2)
	code:branchi(insn.jump.JLE, insn.reg.R3, limit.INTERVAL, counted)
	code:store(insn.reg.R1, OPENED, insn.reg.R0)
	code:storei(insn.reg.R1, LOGGED, 0)
	code:place(counted)
	code:load(insn.reg.R2, insn.reg.R1, LOGGED)
	code:branchi(insn.jump.JGE, insn.reg.R2, limit.BURST, spent)
	code:alui(insn.alu.ADD, insn.reg.R2, 1)
	code:store(insn.reg.R1, LOGGED, insn.reg.R2)
end

-- the index of a stop's line among the places of the object, which its programs share: a line two
-- checks log is one place, and the index is the order the compiler met it in, from 0
local function indexof(places, message)
	local index = places[message]
	if index == nil then
		table.insert(places, message)
		index = #places - 1
		places[message] = index
	end
	return index
end

-- one more stop at the place of that index, in the CPU's own entry of the map ERRORS
local function count(frame, func, index)
	local code, counted = frame.code, frame.code:label()
	code:set(insn.reg.R1, index)
	code:store(insn.reg.FP, frames.KEY, insn.reg.R1, INDEX)
	code:map(insn.reg.R1, stops.ERRORS)
	frame:address(insn.reg.R2, frames.KEY)
	code:helper(func.map_lookup_elem)
	code:branchi(insn.jump.JEQ, insn.reg.R0, 0, counted)
	code:load(insn.reg.R1, insn.reg.R0, 0)
	code:alui(insn.alu.ADD, insn.reg.R1, 1)
	code:store(insn.reg.R0, 0, insn.reg.R1)
	code:place(counted)
end

---
-- Emits each stop's block, after the function's tail: the stop counted at its place, and then its line
-- to the trace ring under the kernel's default rate limit, as luakfunc_err logs a callback's error,
-- since bpf_trace_printk limits nothing; the count comes first, so the limit drops no stop from it.
-- @function luaebpf.emit.stops.emit
-- @tparam luaebpf.emit.frame.stackframe frame the frame of the function being lowered
-- @raise what `luaebpf.proto.script` raises, where `linux.bpf` or `linux.ratelimit` is not a kernel
--   script the compiler reads
function stops.emit(frame)
	if #frame.sites == 0 then
		return
	end
	local code = frame.code
	local func, limit = proto.script("linux.bpf").func, proto.script("linux.ratelimit").default
	for _, site in ipairs(frame.sites) do
		code:source(site.line)
		code:place(site.label)
		count(frame, func, indexof(frame.unit.places, site.message))
		window(frame, func, limit, site.after)
		code:data(insn.reg.R1, FORMAT)
		code:set(insn.reg.R2, #FORMAT)
		code:data(insn.reg.R3, site.message)
		code:helper(func.trace_printk)
		code:jump(site.after)
	end
end

---
-- The map the object's stops count in: a u64 per place and CPU, each CPU adding to its own, so two
-- that stop at one place at once lose neither (Documentation/bpf/map_array.rst).
-- @function luaebpf.emit.stops.counts
-- @tparam table places the line of each place, in the order of its entry
-- @treturn table the map, `{name, type, entries, key, value}`, as `luaebpf.maps` holds one
-- @raise what `luaebpf.proto.script` raises, where `linux.bpf` is not a kernel script the compiler
--   reads
function stops.counts(places)
	return {name = stops.ERRORS, type = proto.script("linux.bpf").map_type.PERCPU_ARRAY, entries = #places,
		key = {size = INDEX}, value = {size = frames.SLOT}}
end

return stops

