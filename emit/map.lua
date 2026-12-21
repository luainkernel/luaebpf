--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The maps a program file declares: a read, a write and a delete through the kernel's helpers, the
-- test that narrows a lookup, and the value or the struct fields the lookup found.
-- @module luaebpf.emit.map

local insn   = require("luaebpf.insn")
local maps   = require("luaebpf.maps")
local shared = require("luaebpf.emit.frame")

-- what each opcode that reads a value does, of a map the body declared and of a struct map value,
-- declared in place below
local mapreads, recordreads = {}, {}

local BYTE   <const> = shared.BYTE
local KEY    <const> = shared.KEY
local MAYBE  <const> = shared.type("map value", "proxy", "untested") -- a map value the program has not tested yet
local NBITS  <const> = shared.NBITS
local NIL    <const> = shared.NIL
-- a struct map value, read a field at a time
local RECORD <const> = shared.type("struct map value", "proxy", recordreads)
local VALUE  <const> = shared.VALUE

local LOOKUP <const> = 1 -- BPF_FUNC_map_lookup_elem
local UPDATE <const> = 2 -- BPF_FUNC_map_update_elem
local DELETE <const> = 3 -- BPF_FUNC_map_delete_elem
local ANY    <const> = 0 -- BPF_ANY, the flags an unconditional update takes
local ENOENT <const> = -2 -- what a delete of a key the map does not hold answers
local NULL   <const> = 0  -- what a lookup of a key the map does not hold answers

local READONLY <const> = "a struct map value is read-only in a compiled function"

local map = {MAYBE = MAYBE}

-- a map holds what its spec packs, and a compiled function has only numbers to pack
local function mapnumber(frame, pc, what)
	frame:refuse(pc, "a map %s is a number here", what)
end

-- the kernel's bpf.map packs a key and a value with string.pack, which raises on one outside
-- its spec
local function packable(frame, pc, spec, what, value)
	if not pcall(string.pack, spec.format, value) then
		frame:refuse(pc, "the map %s %d does not fit '%s'", what, value, spec.format)
	end
end

-- a spec narrower than a word holds the values its signedness reaches, and one the program
-- computes outside them stops the program where string.pack would raise
local function fits(frame, pc, src, spec)
	if spec.size * BYTE == NBITS then
		return
	end
	if not spec.signed then
		return frame:fitsunsigned(pc, src, spec.size, "unsigned overflow")
	end
	local code = frame.code
	code:alu(insn.alu.MOV, insn.reg.R5, src)
	frame:extend(insn.reg.R5, spec.size)
	code:branch(insn.jump.JNE, insn.reg.R5, src, frame:stop(pc, "integer overflow"))
end

-- the register a key or a value is in, held to its spec: at compile time when the compiler
-- holds it
local function packed(frame, pc, state, i, spec, what, scratch)
	local value = state[i]
	if not shared.isinteger(value) then
		mapnumber(frame, pc, what)
	end
	local src = frame:getreg(pc, state, i, scratch)
	if value.k ~= nil then
		packable(frame, pc, spec, what, value.k)
	else
		fits(frame, pc, src, spec)
	end
	return src
end

-- a helper takes the key and the value by address, so each goes to the slot its frame reserves,
-- zeroed first because one narrower than a word leaves the rest of the slot to what was there
local function mapslot(frame, at, src, size)
	frame.code:storei(insn.reg.FP, at, 0)
	frame.code:store(insn.reg.FP, at, src, size)
end

-- the map in R1 and the key's address in R2, where every map helper wants them. Lua registers
-- live in R6-R9 and the frame, so the call clobbers nothing live.
local function maphelper(frame, map)
	frame.code:map(insn.reg.R1, map.name)
	frame:address(insn.reg.R2, KEY)
end

local function maplookup(frame, ins, state, map, key)
	mapslot(frame, KEY, key, map.key.size)
	maphelper(frame, map)
	frame.code:helper(LOOKUP)
	frame:setreg(ins.a, insn.reg.R0)
	state[ins.a] = {t = MAYBE, map = map, name = map.name}
end

local function mapread(frame, pc, ins, state, map)
	maplookup(frame, ins, state, map, packed(frame, pc, state, ins.c, map.key, "key", insn.reg.R3))
end

-- the value a store writes, held to the map's spec, or nil for the assignment that deletes the entry
local function stored(frame, pc, ins, state, map)
	if ins.k then
		local held = frame:constant(pc, ins.c)
		if held == nil then
			return nil
		end
		if math.type(held) ~= "integer" then
			mapnumber(frame, pc, "value")
		end
		packable(frame, pc, map.value, "value", held)
		frame.code:set(insn.reg.R4, held)
		return insn.reg.R4
	end
	local held = state[ins.c]
	if held ~= nil and held.t == NIL then
		return nil
	end
	return packed(frame, pc, state, ins.c, map.value, "value", insn.reg.R4)
end

local function mapstore(frame, pc, ins, state, map, key)
	local code = frame.code
	if map.value.fields ~= nil then
		frame:refuse(pc, READONLY)
	end
	local value = stored(frame, pc, ins, state, map)
	mapslot(frame, KEY, key, map.key.size)
	if value == nil then
		local absent = code:label()
		maphelper(frame, map)
		code:helper(DELETE)
		-- the kernel's bpf.map raises on any delete the map refuses but an absent key's (luabpf_map_checkret)
		code:branchi(insn.jump.JEQ, insn.reg.R0, ENOENT, absent)
		code:branchi(insn.jump.JNE, insn.reg.R0, 0, frame:stop(pc, "the map '%s' refused the delete", map.name))
		code:place(absent)
		return
	end
	mapslot(frame, VALUE, value, map.value.size)
	maphelper(frame, map)
	frame:address(insn.reg.R3, VALUE)
	code:set(insn.reg.R4, ANY)
	code:helper(UPDATE)
	-- the kernel's bpf.map raises on an update the map refuses
	code:branchi(insn.jump.JNE, insn.reg.R0, 0, frame:stop(pc, "the map '%s' refused the update", map.name))
end

-- the map a lookup came from, or the refusal for a register two lookups merged into: a join
-- drops what the paths disagree on, and which map a value is read with is one of those
local function mapfrom(frame, pc, value)
	if value.map == nil then
		frame:refuse(pc, "a map value here comes from more than one map")
	end
	return value.map
end

-- one field of a struct value, at the offset and the width its codec carries, read as the codec reads
-- it
local function mapfield(frame, pc, ins, state, value, key)
	frame:tested(pc, value)
	local field = mapfrom(frame, pc, value).value.fields[key]
	if field == nil then
		frame:refuse(pc, "a map value has no field '%s'", key)
	end
	frame:aligned(pc, string.format("field '%s'", key), field.size)
	frame.code:load(insn.reg.R1, frame:fetch(ins.b, insn.reg.R1), field.offset, field.size)
	frame:decode(state, ins.a, field, key)
end

recordreads.GETFIELD = mapfield

function recordreads.SETFIELD(frame, pc)
	frame:refuse(pc, READONLY)
end

-- bpf.map decodes a struct value into a table keyed by the layout's names, which has no index
function recordreads.GETI(frame, pc)
	frame:refuse(pc, "a struct map value is read by field name, not by index")
end
recordreads.GETTABLE = recordreads.GETI

-- a lookup that finds a struct reads as the struct value, which a field read refuses until the program
-- has tested it
local function isrecord(value)
	return value.map ~= nil and value.map.value.fields ~= nil
end
shared.kind(MAYBE, isrecord, recordreads)

-- a map holds what its spec packs, a number, so a name is no key of one
local function keynumber(frame, pc)
	mapnumber(frame, pc, "key")
end
mapreads.GETTABUP, mapreads.SETTABUP, mapreads.GETFIELD, mapreads.SETFIELD = keynumber, keynumber, keynumber, keynumber

function mapreads.GETI(frame, pc, ins, state, container)
	local target = container.k
	packable(frame, pc, target.key, "key", ins.c)
	frame.code:set(insn.reg.R3, ins.c)
	maplookup(frame, ins, state, target, insn.reg.R3)
end

function mapreads.GETTABLE(frame, pc, ins, state, container)
	mapread(frame, pc, ins, state, container.k)
end

function mapreads.SETI(frame, pc, ins, state, container)
	local target = container.k
	packable(frame, pc, target.key, "key", ins.b)
	frame.code:set(insn.reg.R3, ins.b)
	mapstore(frame, pc, ins, state, target, insn.reg.R3)
end

function mapreads.SETTABLE(frame, pc, ins, state, container)
	local target = container.k
	mapstore(frame, pc, ins, state, target, packed(frame, pc, state, ins.b, target.key, "key", insn.reg.R3))
end

-- a table the body declared as a map
local function ismap(value)
	return maps.declares(value.k)
end
shared.kind(shared.OTHER, ismap, mapreads)

-- the value behind a pointer the program has just found non-null, which is the only place the
-- verifier lets it be read. A struct stays the pointer it is, and its fields are read one at a
-- time from there.
local function mapvalue(frame, pc, state, i, value)
	local map = mapfrom(frame, pc, value)
	local spec = map.value
	if spec.fields ~= nil then
		state[i] = {t = RECORD, map = map, name = value.name}
		return
	end
	frame.code:load(insn.reg.R1, frame:fetch(i, insn.reg.R1), 0, spec.size)
	frame:decode(state, i, spec, value.name)
end

---
-- Narrows a lookup where the program tests it, and the read goes on the branch that found it good: the
-- verifier refuses it anywhere else, and the other branch carries a nil.
-- @function luaebpf.emit.map.testlookup
-- @tparam table frame the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table ins the `TEST`
-- @tparam table state the abstract state, a value per Lua register
-- @treturn boolean `false`, the state carried
-- @raise `<chunk>:<line>: a map value here comes from more than one map`, and what
--   `luaebpf.emit.frame.stackframe:narrow` raises
function map.testlookup(frame, pc, ins, state)
	return frame:narrow(pc, ins, state, NULL, ins.k, mapvalue)
end

return map

