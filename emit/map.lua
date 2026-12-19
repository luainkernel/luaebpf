--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The maps a program file declares: a read, a write and a delete through the kernel's helpers, the
-- test that narrows a lookup, the value or the struct fields the lookup found, and the push of a
-- record to a queue.
-- @module luaebpf.emit.map

local insn  = require("luaebpf.insn")
local maps  = require("luaebpf.maps")
local proto = require("luaebpf.proto")
local frame = require("luaebpf.emit.frame")

local BYTE   <const> = frame.BYTE
local KEY    <const> = frame.KEY
local MAYBE  <const> = frame.type("map value", "proxy", "untested") -- a map value the program has not tested yet
local NBITS  <const> = frame.NBITS
local NIL    <const> = frame.NIL
local PUSH   <const> = frame.type("queue method") -- the push SELF reads off a queue, which CALL lowers
local RECORD <const> = frame.type("struct map value", "proxy") -- a struct map value, read a field at a time
local VALUE  <const> = frame.VALUE

local LOOKUP <const> = 1 -- BPF_FUNC_map_lookup_elem
local UPDATE <const> = 2 -- BPF_FUNC_map_update_elem
local DELETE <const> = 3 -- BPF_FUNC_map_delete_elem
local ANY    <const> = 0 -- BPF_ANY, the flags an unconditional update takes
local ENOENT <const> = -2 -- what a delete of a key the map does not hold answers
local NULL   <const> = 0  -- what a lookup of a key the map does not hold answers

local map = {MAYBE = MAYBE, PUSH = PUSH, RECORD = RECORD}

-- a map holds what its spec packs, and a compiled function has only numbers to pack
local function mapnumber(f, pc, what)
	frame.refuse(f, pc, "a map %s is a number here", what)
end
map.mapnumber = mapnumber

-- the kernel's bpf.map packs a key and a value with string.pack, which raises on one outside
-- its spec
local function packable(f, pc, spec, what, value)
	if not pcall(string.pack, spec.format, value) then
		frame.refuse(f, pc, "the map %s %d does not fit '%s'", what, value, spec.format)
	end
end
map.packable = packable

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
map.packed = packed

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
map.maplookup = maplookup

local function mapread(f, pc, ins, state, map)
	maplookup(f, ins, state, map, packed(f, pc, state, ins.c, map.key, "key", insn.reg.R3))
end
map.mapread = mapread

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
		frame.refuse(f, pc, "a struct map value is read-only in a compiled function")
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
map.mapstore = mapstore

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
map.mapfield = mapfield

-- a queue is declared without a key, and a compiled function reaches it only through 'push'
local function isqueue(value)
	return maps.declares(value) and value.key == nil
end
map.isqueue = isqueue

-- the map a table access names, or nil for a table that is not one; a queue, which has no key, is
-- refused
local function keyed(f, pc, container)
	if container == nil or not maps.declares(container.k) then
		return nil
	end
	if isqueue(container.k) then
		frame.refuse(f, pc, "'%s' is a queue, which a compiled function only pushes to", container.k.name)
	end
	return container.k
end
map.keyed = keyed

-- the map a write names, or the refusal for a table that is not one
local function mapof(f, pc, state, i)
	local target = keyed(f, pc, state[i])
	if target == nil then
		frame.refuse(f, pc, "a table cannot be written in a compiled function")
	end
	return target
end
map.mapof = mapof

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

-- a lookup is narrowed where the program tests it, and the read goes on the branch that found
-- it good: the verifier refuses it anywhere else, and the other branch carries a nil
local function testlookup(f, pc, ins, state)
	return frame.narrow(f, pc, ins, state, NULL, ins.k, mapvalue)
end
map.testlookup = testlookup

-- 'q:push' reads the one method a queue has; q goes to A+1, as SELF puts any receiver, a value the
-- kernel never sees
local function queueself(f, pc, ins, state)
	local recv = state[ins.b]
	local name = frame.constant(f, pc, ins.c)
	if name ~= "push" then
		frame.refuse(f, pc, "a queue has no method '%s' in a compiled function, which only pushes to it", name)
	end
	state[ins.a + 1] = recv
	state[ins.a] = {t = PUSH, k = recv.k, name = recv.name}
end
map.queueself = queueself

-- one value of the record at its offset: the verifier takes a store to the stack only at an offset
-- its width divides, and a field the layout marks bigendian goes most significant byte first
local function stagevalue(f, pc, state, i, value, bottom)
	local offset = value.offset or 0
	if offset % value.size ~= 0 then
		frame.refuse(f, pc, "a push stores a field whole, and %d is not a multiple of its %d bytes", offset,
			value.size)
	end
	local src = packed(f, pc, state, i, value, "value", insn.reg.R1)
	if value.bigendian and value.size > 1 then
		src = frame.move(f, src, insn.reg.R1)
		f.code:swap(src, value.size)
	end
	f.code:store(insn.reg.FP, bottom + offset, src, value.size)
end

-- the record goes below the frame, where no Lua register lives and nothing outlives the call, zeroed
-- whole first, as pack zeroes the padding and every bitfield
local function stage(f, pc, ins, state, spec, values)
	local words = (spec.size + frame.SLOT - 1) // frame.SLOT
	local bottom = frame.depth(f) + words * frame.SLOT
	frame.stack(f, pc, bottom)
	for i = 1, words do
		f.code:storei(insn.reg.FP, -bottom + (i - 1) * frame.SLOT, 0)
	end
	for i, value in ipairs(values) do
		stagevalue(f, pc, state, ins.a + 1 + i, value, -bottom)
	end
	return -bottom
end

-- push answers true where the helper queued the record, and false where it answered an error
local function queued(f, ins, state)
	local code, done = f.code, f.code:label()
	code:set(insn.reg.R1, 1)
	code:branchi(insn.jump.JEQ, insn.reg.R0, 0, done)
	code:set(insn.reg.R1, 0)
	code:place(done)
	frame.setreg(f, ins.a, insn.reg.R1)
	state[ins.a] = {t = frame.BOOL}
end

-- the values pack takes, after the receiver: one integer for a scalar spec, one per field of a codec
local function queuepush(f, pc, ins, state, callee)
	local queue = callee.k
	local values = queue.value.values or {queue.value}
	local nargs = ins.b - 2
	if nargs ~= #values then
		frame.refuse(f, pc, "a push to '%s' is called with %d values, and its spec packs %d", queue.name, nargs,
			#values)
	end
	local at = stage(f, pc, ins, state, queue.value, values)
	f.code:map(insn.reg.R1, queue.name)
	frame.address(f, insn.reg.R2, at)
	f.code:set(insn.reg.R3, ANY)
	f.code:helper(proto.script("linux.bpf").func.map_push_elem)
	if ins.c > 1 then
		queued(f, ins, state)
	end
end
map.queuepush = queuepush

return map

