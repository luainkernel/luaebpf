--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The table a compiled function builds as the key of a map keyed by a `struct` codec: `NEWTABLE` makes
-- it, `SETFIELD` gives it a field, which waits in a word of the frame, and a map's handler packs it in
-- the bytes `codec:pack` writes for the same fields.
-- @module luaebpf.emit.key

local insn   = require("luaebpf.insn")
local shared = require("luaebpf.emit.frame")

-- what each opcode that reads a map key does, declared in place below
local keyreads = {}

local KEYTABLE <const> = shared.type("map key", keyreads)
local SLOT     <const> = shared.SLOT

local COPIED <const> = "a map key cannot be copied in a compiled function"
local NUMBER <const> = "a map key field is a number here"

---
-- A map key in the abstract state: the `NEWTABLE` that built it, as `site`, the fields it was given,
-- each with the number the compiler holds for it or `true`, as `given`, and the instruction that copied
-- it out of its constructor's register, as `copied`. Its register holds no word: each field waits in a
-- word of the frame until a map's handler packs the key.
-- @type luaebpf.emit.key.mapkey
local mapkey = shared.abstract:new{}

local key = {}

local function new(site, given, copied)
	return mapkey:new{t = KEYTABLE, site = site, given = given, copied = copied}
end

---
-- Whether a value is a map key and nothing else.
-- @function luaebpf.emit.key.is
-- @tparam[opt] table value the value in the abstract state
-- @treturn boolean
function key.is(value)
	return value ~= nil and value.t == KEYTABLE
end

---
-- The key given the field `name` too.
-- @function luaebpf.emit.key.mapkey:give
-- @tparam string name the field
-- @tparam[opt] integer held the number the compiler holds for it
-- @treturn luaebpf.emit.key.mapkey
function mapkey:give(name, held)
	local given = shared.copy(self.given)
	given[name] = held or true
	return new(self.site, given)
end

---
-- The key copied into another register by the instruction at `pc`.
-- @function luaebpf.emit.key.mapkey:copy
-- @tparam integer pc the instruction
-- @treturn luaebpf.emit.key.mapkey
function mapkey:copy(pc)
	return new(self.site, self.given, pc)
end

-- the fields both give, each with the number both hold for it, else true, and whether that drops or
-- widens any of `given`
local function meet(given, other)
	local fields, widened = {}, false
	for name, held in pairs(given) do
		local theirs = other[name]
		if theirs ~= nil then
			fields[name] = theirs == held and held or true
		end
		widened = widened or fields[name] ~= held
	end
	return fields, widened
end

-- whether a join into `site` and `copied`, its fields `widened` or not, leaves the key as it is
function mapkey:keeps(site, widened, copied)
	return site == self.site and not widened and copied == self.copied
end

---
-- The key two paths carry: the constructor where both agree on it, the fields both gave, and a copy
-- either made. The key itself where the join leaves it as it is, so the walk settles. A value of
-- another type joins as `luaebpf.emit.frame.abstract:join` does.
-- @function luaebpf.emit.key.mapkey:join
-- @tparam luaebpf.emit.frame.abstract other the value of the other path
-- @treturn luaebpf.emit.frame.abstract
function mapkey:join(other)
	if not key.is(other) then
		return shared.abstract.join(self, other)
	end
	local site = self.site == other.site and self.site or nil
	local given, widened = meet(self.given, site ~= nil and other.given or {})
	local copied = self.copied or other.copied
	return self:keeps(site, widened, copied) and self or new(site, given, copied)
end

---
-- Whether the other value is this very key, which a join that widens nothing answers.
-- @function luaebpf.emit.key.mapkey:same
-- @tparam luaebpf.emit.frame.abstract other
-- @treturn boolean
function mapkey:same(other)
	return self == other
end

-- whether `register` holds the key where its constructor built it: a copy would share the words its
-- fields wait in with the next table that constructor builds
function mapkey:inplace(frame, register)
	return self.site ~= nil and self.copied == nil and frame.proto.code[self.site].a == register
end

-- refuses the key anywhere but where its constructor built it, at the line of the copy that moved it
function mapkey:uncopied(frame, pc, register)
	if not self:inplace(frame, register) then
		frame:refuse(self.copied or pc, COPIED)
	end
end

-- the word of the frame the field `name` of the tables its constructor builds waits in
function mapkey:word(frame, pc, name)
	return frame:hold(pc, string.format("%d.%s", self.site, name))
end

-- refuses a field the layout lacks, the first by name, since bpf.map would pack the table without it
function mapkey:known(frame, pc, spec)
	local names = {}
	for name in pairs(self.given) do
		if spec.fields[name] == nil then
			table.insert(names, name)
		end
	end
	table.sort(names)
	if #names > 0 then
		frame:refuse(pc, "a map key has no field '%s'", names[1])
	end
end

-- the bytes of a key below the frame, zeroed, as codec:pack writes padding
local function zeroed(frame, pc, size)
	local at = frame:below(pc, size)
	for word = 0, (size + SLOT - 1) // SLOT - 1 do
		frame.code:storei(insn.reg.FP, at + word * SLOT, 0)
	end
	return at
end

-- the string.pack item of a field, which a refusal names
local function item(field)
	return (field.signed and "i" or "I") .. field.size
end

local function packfield(frame, pc, at, field, held, word)
	frame.code:load(insn.reg.R1, insn.reg.FP, word)
	if held == true then
		frame:fits(pc, insn.reg.R1, field)
	else
		frame:packable(pc, item(field), held, string.format("map key field '%s'", field.name))
	end
	if field.bigendian and field.size > 1 then
		frame.code:swap(insn.reg.R1, field.size)
	end
	frame:storebytes(at + field.offset, field.size)
end

---
-- Packs the key in `register` below the frame, as `bpf.map` packs the table of its fields with the
-- codec: each field in the order `codec:pack` takes them.
-- @function luaebpf.emit.key.mapkey:pack
-- @tparam luaebpf.emit.frame.stackframe frame the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer register the Lua register
-- @tparam table spec the map's key spec, `{size, fields, order}`
-- @treturn integer the offset of the key's bytes from the frame pointer
-- @raise `<chunk>:<line>: a map key cannot be copied in a compiled function`, `a map key has no field
--   '<name>'`, `the map key lacks field '<name>'`, `the map key field '<name>' <n> does not fit
--   '<item>'`, and what `luaebpf.emit.frame.stackframe:below` raises
function mapkey:pack(frame, pc, register, spec)
	self:uncopied(frame, pc, register)
	self:known(frame, pc, spec)
	local at = zeroed(frame, pc, spec.size)
	for _, field in ipairs(spec.order) do
		local held = self.given[field.name]
		if held == nil then
			frame:refuse(pc, "the map key lacks field '%s'", field.name)
		end
		packfield(frame, pc, at, field, held, self:word(frame, pc, field.name))
	end
	return at
end

-- the register a field's number is in, and the number where the compiler holds it
local function fieldvalue(frame, pc, ins, state)
	if ins.k then
		local held = frame:constant(pc, ins.c)
		if math.type(held) ~= "integer" then
			frame:refuse(pc, NUMBER)
		end
		frame.code:set(insn.reg.R1, held)
		return insn.reg.R1, held
	end
	local value = state[ins.c]
	if value == nil or not value:isinteger() then
		frame:refuse(pc, NUMBER)
	end
	return frame:getreg(pc, state, ins.c, insn.reg.R1), value.k
end

function keyreads.SETFIELD(frame, pc, ins, state, built, name)
	built:uncopied(frame, pc, ins.a)
	local src, held = fieldvalue(frame, pc, ins, state)
	frame.code:store(insn.reg.FP, built:word(frame, pc, name), src)
	state[ins.a] = built:give(name, held)
end

-- a call's argument is such a copy too, which the call refuses itself
function keyreads.MOVE(_, pc, ins, state, built)
	state[ins.a] = built:copy(pc)
end

-- the kernel holds a map key only as the bytes a map's handler packs
local function unread(frame, pc)
	frame:refuse(pc, "'a map key' is read from a value the compiler cannot resolve")
end
keyreads.GETFIELD, keyreads.GETI = unread, unread

function keyreads.GETTABLE(frame, pc, ins, state)
	local index = state[ins.c]
	if index == nil or index.k == nil then
		frame:refuse(pc, "'a map key' is indexed by a value the compiler cannot resolve")
	end
	unread(frame, pc)
end

-- bpf.map packs a struct key from the table's fields by name
local function unnamed(frame, pc)
	frame:refuse(pc, "a map key is given its fields by name")
end
keyreads.SETTABLE, keyreads.SETI = unnamed, unnamed

---
-- A table the function builds, the key of a map keyed by a struct, with no field yet.
-- @function luaebpf.emit.key.NEWTABLE
-- @tparam luaebpf.emit.frame.stackframe frame the frame of the function being lowered
-- @tparam integer pc the instruction
-- @tparam table ins the `NEWTABLE`
-- @tparam table state the abstract state, a value per Lua register
-- @treturn boolean `false`, the state carried past the `EXTRAARG` that follows it
function key.NEWTABLE(frame, pc, ins, state)
	state[ins.a] = new(pc, {})
	frame:reach(pc + 2, state)
	return false
end

return key

