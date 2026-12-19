--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The maps a program file declares: a read, a write and a delete through the kernel's helpers, the
-- test that narrows a lookup, and the value or the struct fields the lookup found.
-- @module luaebpf.emit.map

local insn  = require("luaebpf.insn")
local maps  = require("luaebpf.maps")
local frame = require("luaebpf.emit.frame")

-- what each opcode that reads a value does, of a map the body declared and of a struct map value,
-- declared in place below
local mapreads, recordreads = {}, {}

local BYTE   <const> = frame.BYTE
local KEY    <const> = frame.KEY
local MAYBE  <const> = frame.type("map value", "proxy", "untested") -- a map value the program has not tested yet
local NBITS  <const> = frame.NBITS
local NIL    <const> = frame.NIL
-- a struct map value, read a field at a time
local RECORD <const> = frame.type("struct map value", "proxy", recordreads)
local VALUE  <const> = frame.VALUE

local LOOKUP <const> = 1 -- BPF_FUNC_map_lookup_elem
local UPDATE <const> = 2 -- BPF_FUNC_map_update_elem
local DELETE <const> = 3 -- BPF_FUNC_map_delete_elem
local ANY    <const> = 0 -- BPF_ANY, the flags an unconditional update takes
local ENOENT <const> = -2 -- what a delete of a key the map does not hold answers
local NULL   <const> = 0  -- what a lookup of a key the map does not hold answers

local READONLY <const> = "a struct map value is read-only in a compiled function"

local map = {MAYBE = MAYBE}

-- a map holds what its spec packs, and a compiled function has only numbers to pack
local function mapnumber(f, pc, what)
	frame.refuse(f, pc, "a map %s is a number here", what)
end

-- the kernel's bpf.map packs a key and a value with string.pack, which raises on one outside
-- its spec
local function packable(f, pc, spec, what, value)
	if not pcall(string.pack, spec.format, value) then
		frame.refuse(f, pc, "the map %s %d does not fit '%s'", what, value, spec.format)
	end
end

-- a spec narrower than a word holds the values its signedness reaches, and one the program
-- computes outside them stops the program where string.pack would raise
local function fits(f, pc, src, spec)
	if spec.size * BYTE == NBITS then
		return
	end
	if not spec.signed then
		return frame.fitsunsigned(f, pc, src, spec.size, "unsigned overflow")
	end
	local code = f.code
	code:alu(insn.alu.MOV, insn.reg.R5, src)
	frame.extend(f, insn.reg.R5, spec.size)
	code:branch(insn.jump.JNE, insn.reg.R5, src, frame.stop(f, pc, "integer overflow"))
end

-- the register a key or a value is in, held to its spec: at compile time when the compiler
-- holds it
local function packed(f, pc, state, i, spec, what, scratch)
	local value = state[i]
	if not frame.isinteger(value) then
		mapnumber(f, pc, what)
	end
	local src = frame.getreg(f, pc, state, i, scratch)
	if value.k ~= nil then
		packable(f, pc, spec, what, value.k)
	else
		fits(f, pc, src, spec)
	end
	return src
end

-- a helper takes the key and the value by address, so each goes to the slot its frame reserves,
-- zeroed first because one narrower than a word leaves the rest of the slot to what was there
local function mapslot(f, at, src, size)
	f.code:storei(insn.reg.FP, at, 0)
	f.code:store(insn.reg.FP, at, src, size)
end

-- the map in R1 and the key's address in R2, where every map helper wants them. Lua registers
-- live in R6-R9 and the frame, so the call clobbers nothing live.
local function maphelper(f, map)
	f.code:map(insn.reg.R1, map.name)
	frame.address(f, insn.reg.R2, KEY)
end

local function maplookup(f, ins, state, map, key)
	mapslot(f, KEY, key, map.key.size)
	maphelper(f, map)
	f.code:helper(LOOKUP)
	frame.setreg(f, ins.a, insn.reg.R0)
	state[ins.a] = {t = MAYBE, map = map, name = map.name}
end

local function mapread(f, pc, ins, state, map)
	maplookup(f, ins, state, map, packed(f, pc, state, ins.c, map.key, "key", insn.reg.R3))
end

-- the value a store writes, held to the map's spec, or nil for the assignment that deletes the entry
local function stored(f, pc, ins, state, map)
	if ins.k then
		local held = frame.constant(f, pc, ins.c)
		if held == nil then
			return nil
		end
		if math.type(held) ~= "integer" then
			mapnumber(f, pc, "value")
		end
		packable(f, pc, map.value, "value", held)
		f.code:set(insn.reg.R4, held)
		return insn.reg.R4
	end
	local held = state[ins.c]
	if held ~= nil and held.t == NIL then
		return nil
	end
	return packed(f, pc, state, ins.c, map.value, "value", insn.reg.R4)
end

local function mapstore(f, pc, ins, state, map, key)
	local code = f.code
	if map.value.fields ~= nil then
		frame.refuse(f, pc, READONLY)
	end
	local value = stored(f, pc, ins, state, map)
	mapslot(f, KEY, key, map.key.size)
	if value == nil then
		local absent = code:label()
		maphelper(f, map)
		code:helper(DELETE)
		-- the kernel's bpf.map raises on any delete the map refuses but an absent key's (luabpf_map_checkret)
		code:branchi(insn.jump.JEQ, insn.reg.R0, ENOENT, absent)
		code:branchi(insn.jump.JNE, insn.reg.R0, 0, frame.stop(f, pc, "the map '%s' refused the delete", map.name))
		code:place(absent)
		return
	end
	mapslot(f, VALUE, value, map.value.size)
	maphelper(f, map)
	frame.address(f, insn.reg.R3, VALUE)
	code:set(insn.reg.R4, ANY)
	code:helper(UPDATE)
	-- the kernel's bpf.map raises on an update the map refuses
	code:branchi(insn.jump.JNE, insn.reg.R0, 0, frame.stop(f, pc, "the map '%s' refused the update", map.name))
end

-- the map a lookup came from, or the refusal for a register two lookups merged into: a join
-- drops what the paths disagree on, and which map a value is read with is one of those
local function mapfrom(f, pc, value)
	if value.map == nil then
		frame.refuse(f, pc, "a map value here comes from more than one map")
	end
	return value.map
end

-- one field of a struct value, at the offset and the width its codec carries, read as the codec reads
-- it
local function mapfield(f, pc, ins, state, value, key)
	frame.tested(f, pc, value)
	local field = mapfrom(f, pc, value).value.fields[key]
	if field == nil then
		frame.refuse(f, pc, "a map value has no field '%s'", key)
	end
	frame.aligned(f, pc, string.format("field '%s'", key), field.size)
	f.code:load(insn.reg.R1, frame.fetch(f, ins.b, insn.reg.R1), field.offset, field.size)
	frame.decode(f, state, ins.a, field, key)
end

recordreads.GETFIELD = mapfield

function recordreads.SETFIELD(f, pc)
	frame.refuse(f, pc, READONLY)
end

-- bpf.map decodes a struct value into a table keyed by the layout's names, which has no index
function recordreads.GETI(f, pc)
	frame.refuse(f, pc, "a struct map value is read by field name, not by index")
end
recordreads.GETTABLE = recordreads.GETI

-- a lookup that finds a struct reads as the struct value, which a field read refuses until the program
-- has tested it
local function isrecord(value)
	return value.map ~= nil and value.map.value.fields ~= nil
end
frame.kind(MAYBE, isrecord, recordreads)

-- a map holds what its spec packs, a number, so a name is no key of one
local function keynumber(f, pc)
	mapnumber(f, pc, "key")
end
mapreads.GETTABUP, mapreads.SETTABUP, mapreads.GETFIELD, mapreads.SETFIELD = keynumber, keynumber, keynumber, keynumber

function mapreads.GETI(f, pc, ins, state, container)
	local target = container.k
	packable(f, pc, target.key, "key", ins.c)
	f.code:set(insn.reg.R3, ins.c)
	maplookup(f, ins, state, target, insn.reg.R3)
end

function mapreads.GETTABLE(f, pc, ins, state, container)
	mapread(f, pc, ins, state, container.k)
end

function mapreads.SETI(f, pc, ins, state, container)
	local target = container.k
	packable(f, pc, target.key, "key", ins.b)
	f.code:set(insn.reg.R3, ins.b)
	mapstore(f, pc, ins, state, target, insn.reg.R3)
end

function mapreads.SETTABLE(f, pc, ins, state, container)
	local target = container.k
	mapstore(f, pc, ins, state, target, packed(f, pc, state, ins.b, target.key, "key", insn.reg.R3))
end

-- a table the body declared as a map
local function ismap(value)
	return maps.declares(value.k)
end
frame.kind(frame.OTHER, ismap, mapreads)

-- the value behind a pointer the program has just found non-null, which is the only place the
-- verifier lets it be read. A struct stays the pointer it is, and its fields are read one at a
-- time from there.
local function mapvalue(f, pc, state, i, value)
	local map = mapfrom(f, pc, value)
	local spec = map.value
	if spec.fields ~= nil then
		state[i] = {t = RECORD, map = map, name = value.name}
		return
	end
	f.code:load(insn.reg.R1, frame.fetch(f, i, insn.reg.R1), 0, spec.size)
	frame.decode(f, state, i, spec, value.name)
end

---
-- Narrows a lookup where the program tests it, and the read goes on the branch that found it good: the
-- verifier refuses it anywhere else, and the other branch carries a nil.
-- @function luaebpf.emit.map.testlookup
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table ins the `TEST`
-- @tparam table state the abstract state, a value per Lua register
-- @treturn boolean `false`, the state carried
-- @raise `<chunk>:<line>: a map value here comes from more than one map`, and what
--   `luaebpf.emit.frame.narrow` raises
local function testlookup(f, pc, ins, state)
	return frame.narrow(f, pc, ins, state, NULL, ins.k, mapvalue)
end
map.testlookup = testlookup

return map

