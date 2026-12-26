--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The table a compiled function builds as the key of a map keyed by a `struct` codec, or as the record
-- it pushes to a queue of one: `NEWTABLE` makes it, `SETFIELD` gives it a field, which waits in a word
-- of the frame, and the handler of a map or of a queue packs it in the bytes `codec:pack` writes for the
-- same fields.
-- @module luaebpf.emit.key

local insn     = require("luaebpf.insn")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")

-- what each opcode that reads such a table does, declared in place below: which of the two it is shows
-- only where it is packed
local keyreads = {}

local KEYTABLE <const> = abstract.type("map key or value", keyreads)

local COPIED <const> = "a map key or value cannot be copied in a compiled function"
local FIELD  <const> = "map key or value field"

-- a map holds what its spec packs, and a compiled function has only numbers to pack
local NUMBER <const> = "a %s is a number here"

---
-- A map key, or a queue's record, in the abstract state: the `NEWTABLE` that built it, as `site`, the
-- fields it was given, each with the number the compiler holds for it or `true`, as `given`, and the
-- instruction that copied it out of its constructor's register, as `copied`. Its register holds no word:
-- each field waits in a word of the frame until a handler packs the table.
-- @type luaebpf.emit.key.mapkey
local mapkey = abstract.base:new{}

local key = {}

---
-- What a refusal says of a value a map would pack that is no number, a format of what the value is.
-- @field luaebpf.emit.key.NUMBER
key.NUMBER = NUMBER

local function new(site, given, copied)
	return mapkey:new{t = KEYTABLE, site = site, given = given, copied = copied}
end

---
-- Whether a value is such a table and nothing else.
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
	local given = frames.copy(self.given)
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
-- another type joins as `luaebpf.emit.abstract.base:join` does.
-- @function luaebpf.emit.key.mapkey:join
-- @tparam luaebpf.emit.abstract.base other the value of the other path
-- @treturn luaebpf.emit.abstract.base
function mapkey:join(other)
	if not key.is(other) then
		return abstract.base.join(self, other)
	end
	local site = self.site == other.site and self.site or nil
	local given, widened = meet(self.given, site ~= nil and other.given or {})
	local copied = self.copied or other.copied
	return self:keeps(site, widened, copied) and self or new(site, given, copied)
end

---
-- Whether the other value is this very key, which a join that widens nothing answers.
-- @function luaebpf.emit.key.mapkey:same
-- @tparam luaebpf.emit.abstract.base other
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
	frame:check(self.copied or pc, self:inplace(frame, register), COPIED)
end

-- the word of the frame the field `name` of the tables its constructor builds waits in
function mapkey:word(frame, pc, name)
	return frame:hold(pc, string.format("%d.%s", self.site, name))
end

-- whether codec:pack takes a value for the field `name`, which it takes for none of the bitfields
local function packs(spec, name)
	local field = spec.fields[name]
	return field ~= nil and field.mask == nil
end

-- refuses a field pack takes no value for, the first by name, since bpf.map would pack the table without it
function mapkey:known(frame, pc, spec, what)
	local names = {}
	for name in pairs(self.given) do
		if not packs(spec, name) then
			table.insert(names, name)
		end
	end
	table.sort(names)
	frame:check(pc, #names == 0, "a %s has no field '%s'", what, names[1])
end

local function packfield(frame, pc, at, field, held, word, what)
	frame.code:load(insn.reg.R1, insn.reg.FP, word)
	frame:packfield(pc, at, field, held, string.format("%s field '%s'", what, field.name))
end

---
-- The register to pack a call's table from: the local the `MOVE` right before the `CALL` read, since
-- nothing between the two gives the table a field, or `register` itself.
-- @function luaebpf.emit.key.mapkey:passed
-- @tparam luaebpf.emit.frame.stackframe frame the frame of the function being lowered
-- @tparam integer pc the `CALL`
-- @tparam integer register the Lua register of the argument
-- @treturn integer the Lua register
function mapkey:passed(frame, pc, register)
	return self.copied == pc - 1 and frame.proto.code[self.copied].b or register
end

---
-- Packs the table in `register` below the frame, as `bpf.map` packs it with the codec: each field in the
-- order `codec:pack` takes them.
-- @function luaebpf.emit.key.mapkey:pack
-- @tparam luaebpf.emit.frame.stackframe frame the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer register the Lua register
-- @tparam table spec the spec of the map's key or value, `{size, fields, order}`
-- @tparam string what which of the two it is, `map key` or `map value`
-- @treturn integer the offset of its bytes from the frame pointer
-- @raise `<chunk>:<line>: a map key or value cannot be copied in a compiled function`, `a <what> has no
--   field '<name>'`, `the <what> lacks field '<name>'`, `the <what> field '<name>' <n> does not fit
--   '<item>'`, and what `luaebpf.emit.frame.stackframe:below` raises
function mapkey:pack(frame, pc, register, spec, what)
	self:uncopied(frame, pc, register)
	self:known(frame, pc, spec, what)
	local at = frame:zeroed(pc, spec.size)
	for _, field in ipairs(spec.order) do
		local held = self.given[field.name]
		frame:check(pc, held, "the %s lacks field '%s'", what, field.name)
		packfield(frame, pc, at, field, held, self:word(frame, pc, field.name), what)
	end
	return at
end

-- the register a field's number is in, and the number where the compiler holds it
local function fieldvalue(frame, pc, ins, state)
	if ins.k then
		local held = frame:constant(pc, ins.c)
		frame:check(pc, math.type(held) == "integer", NUMBER, FIELD)
		frame.code:set(insn.reg.R1, held)
		return insn.reg.R1, held
	end
	local value = state[ins.c]
	frame:check(pc, abstract.isinteger(value), NUMBER, FIELD)
	return frame:getreg(pc, state, ins.c, insn.reg.R1), value.k
end

function keyreads.SETFIELD(frame, pc, ins, state, built, name)
	built:uncopied(frame, pc, ins.a)
	local src, held = fieldvalue(frame, pc, ins, state)
	frame.code:store(insn.reg.FP, built:word(frame, pc, name), src)
	state[ins.a] = built:give(name, held)
end

-- a call's argument is such a copy too, which a queue's push reads through and any other call refuses
function keyreads.MOVE(_, pc, ins, state, built)
	state[ins.a] = built:copy(pc)
end

-- the kernel holds such a table only as the bytes a handler packs
local function unread(frame, pc)
	frame:refuse(pc, "'a map key or value' is read from a value the compiler cannot resolve")
end
keyreads.GETFIELD, keyreads.GETI = unread, unread

function keyreads.GETTABLE(frame, pc, ins, state)
	local index = state[ins.c]
	frame:check(pc, index ~= nil and index.k ~= nil,
		"'a map key or value' is indexed by a value the compiler cannot resolve")
	unread(frame, pc)
end

-- bpf.map packs a struct from the table's fields by name
local function unnamed(frame, pc)
	frame:refuse(pc, "a map key or value is given its fields by name")
end
keyreads.SETTABLE, keyreads.SETI = unnamed, unnamed

---
-- A table the function builds, the key of a map keyed by a struct or the record of a queue, with no
-- field yet.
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

