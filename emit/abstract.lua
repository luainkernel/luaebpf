--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- What the compiler knows of a Lua register, which every lowering shares.
--
-- The name is abstract interpretation's: the compiler walks a function without running it, and carries
-- for each register an abstract value, what holds of it on every run, "a number" or "a number that may be
-- nil", in place of the number a run puts there. The values of all the registers at an instruction are
-- the abstract state, and where two paths meet, the values they carry for a register are joined into one.
--
-- The module declares the types a register may hold, the four `luaebpf.emit.frame.stackframe:resolve`
-- gives among them, the classes of types the frame's checks read, and the abstract value.
-- @module luaebpf.emit.abstract

local class = require("lunatik.class")
local check = require("luaebpf.check")

local abstract = {}

abstract.ABSENT = -1 -- an optional's nil, which a kfunc answers where Lua answers nil (luakfunc_action)

abstract.typenames = {}

-- the masks the frame's checks read, widened by each lowering that declares a type into one, so a
-- reader takes the field where it uses it and never copies it into a local
abstract.classes = {
	word     = 0, -- a value the kernel holds as a word
	proxy    = 0, -- a pointer the kernel holds, or an offset into one, read through a proxy
	untested = 0, -- a word the program must test before the kernel reads it
	optional = 0, -- an untested number, ABSENT where Lua has nil
	method   = 0, -- a method read off its receiver, which only the call it is read for takes
}

-- what each type does under the opcodes that read a value of it, by its bit, and the kinds of its
-- values a lowering tells apart by what the state holds of one
local declared = {}

local nextbit = 1

---
-- Declares what a Lua register may hold, a bit each, by the lowering whose code first gives a register
-- that type, so a construct adds its own without editing a list every lowering shares, with what a
-- value of it does under each opcode that reads it. A handler is keyed by the opcode's name and called
-- as `handler(frame, pc, ins, state, value)`, `value` the one the opcode reads: the container of
-- `GETTABUP`, `SETTABUP`, `GETFIELD`, `SETFIELD`, `GETI`, `GETTABLE`, `SETI` and `SETTABLE`, a field's
-- name following it for `GETTABUP`, `GETFIELD` and `SETFIELD`, the receiver of `SELF`, the method's name
-- following it, the source of `MOVE`, the operand of `LEN` and the callee of `CALL`; `method`, the call of
-- a method `SELF` read off the value, is called with the method, which carries the value as `recv`. A
-- `GETTABLE` whose key is a string the compiler holds calls the handler of the `GETFIELD` or the `SELF` it
-- stands for, and such a `SETTABLE` that of the `SETFIELD`. An opcode does its own with a value whose type
-- declares no handler for it.
-- @function luaebpf.emit.abstract.type
-- @tparam string name what a refusal calls a value of the type
-- @param ... the names of the classes the type joins, of `luaebpf.emit.abstract.classes`, and last, if
-- the type declares any, its handlers, a table by opcode
-- @treturn integer the type's bit
-- @raise `'<class>' is not a class the frame reads`, at the caller's line
function abstract.type(name, ...)
	local among = {...}
	local reads = type(among[#among]) == "table" and table.remove(among) or {}
	local bit = nextbit
	nextbit = bit << 1
	abstract.typenames[bit] = name
	for _, class in ipairs(among) do
		check(abstract.classes[class], "'%s' is not a class the frame reads", class)
		abstract.classes[class] = abstract.classes[class] | bit
	end
	declared[bit] = {reads = reads, kinds = {}}
	return bit
end

abstract.INT  = abstract.type("number", "word")
abstract.BOOL = abstract.type("boolean", "word")
abstract.NIL  = abstract.type("nil", "word")

-- a value the compiler knows and the kernel never sees
abstract.OTHER = abstract.type("compile-time value")

---
-- Tells apart, among the values of a type, those a lowering reads in a way of its own: a value of the
-- type that `is` answers true for reads by `reads` in place of its type's handlers. A table the body
-- holds is a compile-time value whether it is a map, a queue, a codec or a runtime, and a lookup is a
-- map value whether or not its map holds a struct, while the join reads the type alone. The kinds of a
-- type are tried in the order they were declared.
-- @function luaebpf.emit.abstract.kind
-- @tparam integer bit the type
-- @tparam function is whether a value of the type is of the kind, handed the value
-- @tparam table reads the handlers of the kind, as `luaebpf.emit.abstract.type` takes them
-- @tparam[opt] string name what a refusal calls a value of the kind, by default what it calls one of
-- the type
function abstract.kind(bit, is, reads, name)
	table.insert(declared[bit].kinds, {is = is, reads = reads, name = name})
end

-- the kind of the value's type that the value is of, nil for one of none
local function kindof(value)
	local of = declared[value.t]
	for _, kind in ipairs(of and of.kinds or {}) do
		if kind.is(value) then
			return kind
		end
	end
end

---
-- A value of the abstract state, what the compiler knows of a Lua register: `t` its type, `k` the
-- compile-time value it holds, `name` what the source calls it, `map` the map a lookup came from,
-- `codec` the codec a view reads with, and `recv` and `register` the receiver a method was read off and
-- the register it was read into. A type whose values hold more than these, and join by it, derives its
-- own class, with a `join` and a `same`. A register no path set holds `luaebpf.emit.abstract.unset`.
-- @type luaebpf.emit.abstract.base
abstract.base = class{}

---
-- The handler the value's type, or its kind, declares for an opcode that reads the value: `nil` for a
-- register a join left with several types, and for a type or a kind that declares none, where the
-- opcode does what it does with any other value.
-- @function luaebpf.emit.abstract.base:handler
-- @tparam string op the opcode's name, `GETFIELD`, or `method` for the call of a method read off it
-- @treturn function|nil the handler
function abstract.base:handler(op)
	local of = kindof(self) or declared[self.t]
	return of and of.reads[op]
end

-- a join reads as the type it holds first and what else it may be, nil last, so that a refusal never
-- names it as one type, e.g. "number that may be nil"
local function joinname(t)
	local mask = t & ~abstract.NIL
	local first = mask & -mask
	local others = {}
	mask = mask ~ first
	while mask ~= 0 do
		local bit = mask & -mask
		table.insert(others, "a " .. abstract.typenames[bit])
		mask = mask ~ bit
	end
	if t & abstract.NIL ~= 0 then
		table.insert(others, abstract.typenames[abstract.NIL])
	end
	return string.format("%s that may be %s", abstract.typenames[first], table.concat(others, " or "))
end

---
-- The name a refusal gives a value: its kind's, where the kind has one, the Lua type of one the
-- compiler holds, its type's name, or a join's as the type it holds first and what else it may be, nil
-- last, so that a refusal never names it as one type.
-- @function luaebpf.emit.abstract.base:typename
-- @treturn string
function abstract.base:typename()
	local kind = kindof(self)
	if kind and kind.name then
		return kind.name
	end
	if self.t == abstract.OTHER and self.k ~= nil then
		return type(self.k)
	end
	return abstract.typenames[self.t] or joinname(self.t)
end

---
-- Whether a value's type names one Lua type. A join widens a register to several, and the bits say
-- which for none of them: false, nil and the integer zero are one word.
-- @function luaebpf.emit.abstract.base:exact
-- @treturn boolean
function abstract.base:exact()
	local mask = self.t
	return mask ~= 0 and (mask & (mask - 1)) == 0
end

---
-- Whether the compiler holds the value itself, rather than the register.
-- @function luaebpf.emit.abstract.base:held
-- @treturn boolean
function abstract.base:held()
	return self.k ~= nil or self.t == abstract.NIL
end

---
-- The join of the value with the one another path carries: the types of both, the compile-time value
-- only where every path agrees on it, the map a lookup came from where the other path agrees on it or
-- is nil, and the codec a view reads with where every path agrees on it. A join with
-- `luaebpf.emit.abstract.unset` is the other value.
-- @function luaebpf.emit.abstract.base:join
-- @tparam luaebpf.emit.abstract.base other
-- @treturn luaebpf.emit.abstract.base one of the two where the join leaves it as it is
function abstract.base:join(other)
	if other == abstract.unset or self:same(other) then
		return self
	end
	if self == abstract.unset then
		return other
	end
	local map = self.map == other.map and self.map or self.t == abstract.NIL and other.map
		or other.t == abstract.NIL and self.map or nil
	return abstract.value{t = self.t | other.t, k = self.k == other.k and self.k or nil,
		name = self.name == other.name and self.name or nil, map = map,
		codec = self.codec == other.codec and self.codec or nil}
end

---
-- Whether two values of the abstract state are the same value: the same type, constant, map and
-- codec.
-- @function luaebpf.emit.abstract.base:same
-- @tparam luaebpf.emit.abstract.base other
-- @treturn boolean
function abstract.base:same(other)
	return self.t == other.t and self.k == other.k and self.map == other.map and self.codec == other.codec
end

---
-- The value's name quoted, or what the caller says of one with none.
-- @function luaebpf.emit.abstract.base:named
-- @tparam string otherwise what a value with no name reads as
-- @treturn string
function abstract.base:named(otherwise)
	return self.name and string.format("'%s'", self.name) or otherwise
end

---
-- Whether a value may be of a type of the mask, which a join leaves as one of several.
-- @function luaebpf.emit.abstract.base:maybe
-- @tparam integer mask types, or a class of `luaebpf.emit.abstract.classes`
-- @treturn boolean
function abstract.base:maybe(mask)
	return (self.t & mask) ~= 0
end

---
-- Whether a value is a number and nothing else.
-- @function luaebpf.emit.abstract.base:isinteger
-- @treturn boolean
function abstract.base:isinteger()
	return self.t == abstract.INT
end

---
-- Whether a value may be an optional number the program has not tested.
-- @function luaebpf.emit.abstract.base:isoptional
-- @treturn boolean
function abstract.base:isoptional()
	return self:maybe(abstract.classes.optional)
end

---
-- Whether a value is a method read off its receiver.
-- @function luaebpf.emit.abstract.base:ismethod
-- @treturn boolean
function abstract.base:ismethod()
	return self:maybe(abstract.classes.method)
end

---
-- Whether a method can be read off a value: a runtime, a proxy, or a value whose type lowers a method
-- called on it.
-- @function luaebpf.emit.abstract.base:hasmethods
-- @treturn boolean
function abstract.base:hasmethods()
	return self:maybe(abstract.classes.proxy) or self:handler("SELF") ~= nil or self:handler("method") ~= nil
end

--- What a register holds.
-- @section registers

---
-- Makes a table of a value's fields a value of the abstract state.
-- @function luaebpf.emit.abstract.value
-- @tparam table fields `t`, and the others the type holds
-- @treturn luaebpf.emit.abstract.base
function abstract.value(fields)
	return abstract.base:new(fields)
end

---
-- What a register no path set holds: a value of no type, which declares no handler and which a refusal
-- calls `undefined value`.
-- @field luaebpf.emit.abstract.unset
abstract.unset = abstract.value{t = 0}
abstract.typenames[abstract.unset.t] = "undefined value"

-- the type a register takes of a value the body computed, by its Lua type: none of a float, which
-- the kernel's Lua has not
local holds = {
	integer = abstract.INT,
	boolean = abstract.BOOL,
	["nil"] = abstract.NIL,
	table = abstract.OTHER,
	["function"] = abstract.OTHER,
	string = abstract.OTHER,
}

---
-- The type a register takes of a value the body computed or a constant of the function: a number,
-- a boolean and nil their own, a table, a function and a string a compile-time value.
-- @function luaebpf.emit.abstract.typeof
-- @param value the value
-- @treturn integer|nil the type's bit, nil for a value no register holds
function abstract.typeof(value)
	return holds[math.type(value) or type(value)]
end

---
-- The word the kernel holds of a number, a boolean or nil: the number, 1 for true, 0 for false and nil.
-- @function luaebpf.emit.abstract.word
-- @param value the value
-- @treturn integer
function abstract.word(value)
	return math.type(value) == "integer" and value or value and 1 or 0
end

return abstract

