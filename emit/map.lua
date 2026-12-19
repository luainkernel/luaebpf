--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The maps a program file declares: a read, a write and a delete through the kernel's helpers, the
-- test that narrows a lookup, the value or the struct fields the lookup found, and the table a
-- function builds as the key of a map keyed by a struct, NEWTABLE among the opcodes this module lowers.
-- @module luaebpf.emit.map

local insn  = require("luaebpf.insn")
local maps  = require("luaebpf.maps")
local frame = require("luaebpf.emit.frame")

-- what each opcode that reads a value does, of a map the body declared, of a struct map value and of
-- a map key, declared in place below
local mapreads, recordreads, keyreads = {}, {}, {}

local BYTE   <const> = frame.BYTE
local KEY    <const> = frame.KEY
-- a table a compiled function builds, the key of a map keyed by a struct: its register holds no word,
-- and each field it is given waits in a word of the frame until a map's handler packs it
local KEYTABLE <const> = frame.type("map key", keyreads)
local MAYBE  <const> = frame.type("map value", "proxy", "untested") -- a map value the program has not tested yet
local NBITS  <const> = frame.NBITS
local NIL    <const> = frame.NIL
-- a struct map value, read a field at a time
local RECORD <const> = frame.type("struct map value", "proxy", recordreads)
local SLOT   <const> = frame.SLOT
local VALUE  <const> = frame.VALUE

local LOOKUP <const> = 1 -- BPF_FUNC_map_lookup_elem
local UPDATE <const> = 2 -- BPF_FUNC_map_update_elem
local DELETE <const> = 3 -- BPF_FUNC_map_delete_elem
local ANY    <const> = 0 -- BPF_ANY, the flags an unconditional update takes
local ENOENT <const> = -2 -- what a delete of a key the map does not hold answers
local NULL   <const> = 0  -- what a lookup of a key the map does not hold answers

local READONLY <const> = "a struct map value is read-only in a compiled function"

-- the widths of a store, the widest first
local widths = {8, 4, 2, 1}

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

-- the map in R1 and the address of its key, at `at` in the frame, in R2, where every map helper wants
-- them. Lua registers live in R6-R9 and the frame, so the call clobbers nothing live.
local function maphelper(f, map, at)
	f.code:map(insn.reg.R1, map.name)
	frame.address(f, insn.reg.R2, at)
end

-- bpf.map packs a struct key from a table of the struct's fields, which no other value is
local function untabled(f, pc, map)
	frame.refuse(f, pc, "the map '%s' is keyed by a struct; its key is a table of its fields", map.name)
end

-- the map key in Lua register i, where its constructor built it, the one register a key is used through:
-- a copy into another local is refused, and so is a register two constructors' tables join in
local function built(f, pc, state, i)
	local key = state[i]
	if key.site == nil or f.proto.code[key.site].a ~= i then
		frame.refuse(f, pc, "a map key cannot be copied in a compiled function")
	end
	return key
end

-- the word of the frame the field `name` of the tables a constructor builds waits in
local function fieldword(f, pc, site, name)
	return frame.hold(f, pc, string.format("%d.%s", site, name))
end

-- a name a table gives that the codec's layout lacks, the first in order, since bpf.map would pack the
-- table without it
local function unknown(f, pc, spec, given)
	local names = {}
	for name in pairs(given) do
		if spec.fields[name] == nil then
			table.insert(names, name)
		end
	end
	table.sort(names)
	if #names > 0 then
		frame.refuse(f, pc, "a map key has no field '%s'", names[1])
	end
end

-- the bytes below the frame a struct key is packed in, zeroed, as codec:pack writes padding: nothing
-- outlives the helper's call they are handed to
local function below(f, pc, size)
	local words = (size + SLOT - 1) // SLOT
	local bottom = frame.depth(f) + words * SLOT
	frame.stack(f, pc, bottom)
	for word = 0, words - 1 do
		f.code:storei(insn.reg.FP, word * SLOT - bottom, 0)
	end
	return -bottom
end

-- the width of the store of a field's bytes from `at` on, `left` of them: the widest the verifier takes
-- there, which refuses a store to the stack not aligned to its width
local function piece(at, left)
	for _, width in ipairs(widths) do
		if width <= left and at % width == 0 then
			return width
		end
	end
end

-- R1 stored as `size` bytes at `at`, as a store of that width lays them out, a piece at a time where `at`
-- is not aligned to it; R2 carries each piece shifted out of R1
local function pieces(f, at, size)
	local code, done = f.code, 0
	while done < size do
		local width = piece(at + done, size - done)
		local shift = (f.unit.bigendian and size - done - width or done) * BYTE
		local src = insn.reg.R1
		if shift ~= 0 then
			src = frame.move(f, insn.reg.R1, insn.reg.R2)
			code:alui(insn.alu.RSH, src, shift)
		end
		code:store(insn.reg.FP, at + done, src, width)
		done = done + width
	end
end

-- one field of a struct key, out of the word it waited in: held to its width and sign where pack would
-- raise, at compile time where the compiler holds it, most significant byte first where the layout
-- marks it bigendian, at its offset in the key
local function packfield(f, pc, at, field, given, word)
	f.code:load(insn.reg.R1, insn.reg.FP, word)
	if given == true then
		fits(f, pc, insn.reg.R1, field)
	else
		packable(f, pc, {format = (field.signed and "i" or "I") .. field.size},
			string.format("key field '%s'", field.name), given)
	end
	if field.bigendian and field.size > 1 then
		f.code:swap(insn.reg.R1, field.size)
	end
	pieces(f, at + field.offset, field.size)
end

-- the address of a struct key, packed as bpf.map packs the table of its fields with the codec: each
-- field the table gave, in the order pack takes them
local function structkey(f, pc, state, i, map)
	local key, spec = state[i], map.key
	if key == nil or key.t ~= KEYTABLE then
		untabled(f, pc, map)
	end
	built(f, pc, state, i)
	unknown(f, pc, spec, key.given)
	local at = below(f, pc, spec.size)
	for _, field in ipairs(spec.order) do
		local given = key.given[field.name]
		if given == nil then
			frame.refuse(f, pc, "the map key lacks field '%s'", field.name)
		end
		packfield(f, pc, at, field, given, fieldword(f, pc, key.site, field.name))
	end
	return at
end

-- the address of the key in Lua register i a map's helper reads: a number held to the map's spec in the
-- word the frame reserves for a key, or the bytes of a struct key below the frame
local function keyed(f, pc, state, i, map)
	if map.key.fields ~= nil then
		return structkey(f, pc, state, i, map)
	end
	mapslot(f, KEY, packed(f, pc, state, i, map.key, "key", insn.reg.R3), map.key.size)
	return KEY
end

-- the address of a key the instruction carries, an integer, held to the map's spec
local function constkey(f, pc, map, index)
	if map.key.fields ~= nil then
		untabled(f, pc, map)
	end
	packable(f, pc, map.key, "key", index)
	f.code:set(insn.reg.R3, index)
	mapslot(f, KEY, insn.reg.R3, map.key.size)
	return KEY
end

local function maplookup(f, ins, state, map, at)
	maphelper(f, map, at)
	f.code:helper(LOOKUP)
	frame.setreg(f, ins.a, insn.reg.R0)
	state[ins.a] = {t = MAYBE, map = map, name = map.name}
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

local function mapstore(f, pc, ins, state, map, at)
	local code = f.code
	if map.value.fields ~= nil then
		frame.refuse(f, pc, READONLY)
	end
	local value = stored(f, pc, ins, state, map)
	if value == nil then
		local absent = code:label()
		maphelper(f, map, at)
		code:helper(DELETE)
		-- the kernel's bpf.map raises on any delete the map refuses but an absent key's (luabpf_map_checkret)
		code:branchi(insn.jump.JEQ, insn.reg.R0, ENOENT, absent)
		code:branchi(insn.jump.JNE, insn.reg.R0, 0, frame.stop(f, pc, "the map '%s' refused the delete", map.name))
		code:place(absent)
		return
	end
	mapslot(f, VALUE, value, map.value.size)
	maphelper(f, map, at)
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

-- a map holds what its spec packs, a number or a struct, so a name is no key of one
local function keynumber(f, pc, _, _, container)
	if container.k.key.fields ~= nil then
		untabled(f, pc, container.k)
	end
	mapnumber(f, pc, "key")
end
mapreads.GETTABUP, mapreads.SETTABUP, mapreads.GETFIELD, mapreads.SETFIELD = keynumber, keynumber, keynumber, keynumber

function mapreads.GETI(f, pc, ins, state, container)
	local target = container.k
	maplookup(f, ins, state, target, constkey(f, pc, target, ins.c))
end

function mapreads.GETTABLE(f, pc, ins, state, container)
	local target = container.k
	maplookup(f, ins, state, target, keyed(f, pc, state, ins.c, target))
end

function mapreads.SETI(f, pc, ins, state, container)
	local target = container.k
	mapstore(f, pc, ins, state, target, constkey(f, pc, target, ins.b))
end

function mapreads.SETTABLE(f, pc, ins, state, container)
	local target = container.k
	mapstore(f, pc, ins, state, target, keyed(f, pc, state, ins.b, target))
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

-- the register a field's number is in, and the number where the compiler holds it
local function fieldvalue(f, pc, ins, state)
	if ins.k then
		local held = frame.constant(f, pc, ins.c)
		if math.type(held) ~= "integer" then
			mapnumber(f, pc, "key field")
		end
		f.code:set(insn.reg.R1, held)
		return insn.reg.R1, held
	end
	local value = state[ins.c]
	if not frame.isinteger(value) then
		mapnumber(f, pc, "key field")
	end
	return frame.getreg(f, pc, state, ins.c, insn.reg.R1), value.k
end

-- every register that holds a table of the constructor `key.site` holds the one it built last, since a
-- loop's entry carries none of its tables, so a field given through one is given through each: a copy
-- moved back into the constructor's register reads it
local function share(state, key)
	for i, value in pairs(state) do
		if value.site == key.site then
			state[i] = key
		end
	end
end

-- a field given by name waits in its word of the frame until a map's handler packs the key
function keyreads.SETFIELD(f, pc, ins, state)
	local key = built(f, pc, state, ins.a)
	local name = tostring(frame.constant(f, pc, ins.b))
	local src, held = fieldvalue(f, pc, ins, state)
	f.code:store(insn.reg.FP, fieldword(f, pc, key.site, name), src)
	local given = frame.copy(key.given)
	given[name] = held or true
	share(state, {t = KEYTABLE, site = key.site, given = given})
end

-- bpf.map packs a struct key from the table's fields by name, which no index or computed name gives
local function unnamed(f, pc)
	frame.refuse(f, pc, "a map key is given its fields by name")
end
keyreads.SETTABLE, keyreads.SETI = unnamed, unnamed

-- a table a compiled function builds is the key of a map keyed by a struct, with no field yet; the
-- EXTRAARG that always follows NEWTABLE carries the sizes of the table, which nothing here reads
function map.NEWTABLE(f, pc, ins, state)
	state[ins.a] = {t = KEYTABLE, site = pc, given = {}}
	frame.reach(f, pc + 2, state)
	return false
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

