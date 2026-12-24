--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- What every lowering shares: the declaration of a type a Lua register may hold, and the four
-- `resolve` gives, the words each frame reserves and those a lowering holds, the abstract state the
-- walk carries along each edge, where a Lua register lives and the truth Lua reads in it, the loops
-- whose iterator a jump out of them destroys, the jumps, and the way out of a check that stops the
-- program, which counts the stop at its place and logs the error Lua raises there.
-- @module luaebpf.emit.frame

local class = require("lunatik.class")
local check = require("luaebpf.check")
local insn  = require("luaebpf.insn")
local proto = require("luaebpf.proto")

local NREGS    <const> = 4   -- Lua registers 0..3 live in r6..r9; the rest spill to the frame
local FIRST    <const> = insn.reg.R6
local SLOT     <const> = 8
local NBITS    <const> = 64
local BYTE     <const> = 8   -- bits

-- the words every frame reserves: the flag a callee raises through the pointer its caller
-- passed, where the callee keeps that pointer, since R1-R5 do not survive a nested call, and
-- the key and the value a map helper is handed by address, the value also where a packet read
-- copies its bytes
local RESERVED <const> = 4
local ABORTED  <const> = -SLOT
local CALLER   <const> = -SLOT * 2
local KEY      <const> = -SLOT * 3
local VALUE    <const> = -SLOT * 4

local PAST     <const> = math.maxinteger -- where an abort jumps to: past every loop

local ABSENT   <const> = -1 -- an optional's nil, which a kfunc answers where Lua answers nil (luakfunc_action)

-- the widths of a store, the widest first
local widths = {8, 4, 2, 1}

-- the kfuncs of the kernel's open-coded iterator (kernel/bpf/bpf_iter.c), which counts the passes of
-- a loop whose bound the program computes, and which the kernel holds until the program destroys it
local iterator = {new = "bpf_iter_num_new", next = "bpf_iter_num_next", destroy = "bpf_iter_num_destroy"}

-- a stop's line goes to bpf_trace_printk as this format's argument: before v7.1 the helper prints
-- nothing for a format holding a byte past ASCII, which a file's path may (bpf_bprintf_prepare)
local FORMAT <const> = "%s\0"

-- the window a stop's line is rate limited in, two words of the object's .data, which its programs
-- share: a block names it first, so it heads .data, aligned for its words
local WINDOW <const> = ("\0"):rep(SLOT * 2)
local OPENED <const> = 0    -- the jiffies it opened at
local LOGGED <const> = SLOT -- the lines it logged since

local ERRORS <const> = "luaebpf_errors" -- the map a stop counts in, at the index of its place
local INDEX <const> = 4                 -- the bytes of the index, the u32 an array map takes

local typenames = {}

-- the masks the frame's checks read, widened by each lowering that declares a type into one, so a
-- reader takes the field where it uses it and never copies it into a local
local classes = {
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
-- @function luaebpf.emit.frame.type
-- @tparam string name what a refusal calls a value of the type
-- @param ... the names of the classes the type joins, of `luaebpf.emit.frame.classes`, and last, if
-- the type declares any, its handlers, a table by opcode
-- @treturn integer the type's bit
-- @raise `'<class>' is not a class the frame reads`, at the caller's line
local function newtype(name, ...)
	local among = {...}
	local reads = type(among[#among]) == "table" and table.remove(among) or {}
	local bit = nextbit
	nextbit = bit << 1
	typenames[bit] = name
	for _, class in ipairs(among) do
		check(classes[class], "'%s' is not a class the frame reads", class)
		classes[class] = classes[class] | bit
	end
	declared[bit] = {reads = reads, kinds = {}}
	return bit
end

local INT  <const> = newtype("number", "word")
local BOOL <const> = newtype("boolean", "word")
local NIL  <const> = newtype("nil", "word")

-- a value the compiler knows and the kernel never sees
local OTHER <const> = newtype("compile-time value")

local shared = {
	NREGS = NREGS, SLOT = SLOT, NBITS = NBITS, BYTE = BYTE, RESERVED = RESERVED, ABORTED = ABORTED,
	CALLER = CALLER, KEY = KEY, VALUE = VALUE, INT = INT, BOOL = BOOL, NIL = NIL, OTHER = OTHER,
	ABSENT = ABSENT, ERRORS = ERRORS, classes = classes, type = newtype, typenames = typenames,
	iterator = iterator,
}

---
-- Tells apart, among the values of a type, those a lowering reads in a way of its own: a value of the
-- type that `is` answers true for reads by `reads` in place of its type's handlers. A table the body
-- holds is a compile-time value whether it is a map, a queue, a codec or a runtime, and a lookup is a
-- map value whether or not its map holds a struct, while the name a refusal gives the value, and the
-- join, read the type alone. The kinds of a type are tried in the order they were declared.
-- @function luaebpf.emit.frame.kind
-- @tparam integer bit the type
-- @tparam function is whether a value of the type is of the kind, handed the value
-- @tparam table reads the handlers of the kind, as `luaebpf.emit.frame.type` takes them
function shared.kind(bit, is, reads)
	table.insert(declared[bit].kinds, {is = is, reads = reads})
end

---
-- A value of the abstract state, what the compiler knows of a Lua register: `t` its type, `k` the
-- compile-time value it holds, `name` what the source calls it, `map` the map a lookup came from,
-- `codec` the codec a view reads with, and `recv` and `register` the receiver a method was read off and
-- the register it was read into. A type whose values hold more than these, and join by it, derives its
-- own class, with a `join` and a `same`. A register no path set holds nil, which has no methods, and
-- `luaebpf.emit.frame.typename` names what a register holds for a refusal.
-- @type luaebpf.emit.frame.abstract
local abstract = class{}
shared.abstract = abstract

---
-- Makes a table of a value's fields a value of the abstract state.
-- @function luaebpf.emit.frame.value
-- @tparam table fields `t`, and the others the type holds
-- @treturn luaebpf.emit.frame.abstract
function shared.value(fields)
	return abstract:new(fields)
end

---
-- The handler the value's type, or its kind, declares for an opcode that reads the value: `nil` for a
-- register a join left with several types, and for a type or a kind that declares none, where the
-- opcode does what it does with any other value.
-- @function luaebpf.emit.frame.abstract:handler
-- @tparam string op the opcode's name, `GETFIELD`, or `method` for the call of a method read off it
-- @treturn function|nil the handler
function abstract:handler(op)
	local of = declared[self.t]
	if of == nil then
		return nil
	end
	for _, kind in ipairs(of.kinds) do
		if kind.is(self) then
			return kind.reads[op]
		end
	end
	return of.reads[op]
end

-- a join reads as the type it holds first and what else it may be, nil last, so that a refusal never
-- names it as one type, e.g. "number that may be nil"
local function joinname(t)
	local mask = t & ~NIL
	local first = mask & -mask
	local others = {}
	mask = mask ~ first
	while mask ~= 0 do
		local bit = mask & -mask
		table.insert(others, "a " .. typenames[bit])
		mask = mask ~ bit
	end
	if t & NIL ~= 0 then
		table.insert(others, typenames[NIL])
	end
	return string.format("%s that may be %s", typenames[first], table.concat(others, " or "))
end

---
-- The name a refusal gives a value: the Lua type of one the compiler holds, its type's name, or a
-- join's as the type it holds first and what else it may be, nil last, so that a refusal never names
-- it as one type.
-- @function luaebpf.emit.frame.abstract:typename
-- @treturn string
function abstract:typename()
	if self.t == OTHER and self.k ~= nil then
		return type(self.k)
	end
	return typenames[self.t] or joinname(self.t)
end

---
-- The name a refusal gives what a register holds: the value's own, or `undefined value` for a register
-- no path set.
-- @function luaebpf.emit.frame.typename
-- @tparam[opt] luaebpf.emit.frame.abstract value what the register holds
-- @treturn string
function shared.typename(value)
	return value ~= nil and value:typename() or "undefined value"
end

---
-- Whether a value's type names one Lua type. A join widens a register to several, and the bits say
-- which for none of them: false, nil and the integer zero are one word.
-- @function luaebpf.emit.frame.abstract:exact
-- @treturn boolean
function abstract:exact()
	local mask = self.t
	return mask ~= 0 and (mask & (mask - 1)) == 0
end

---
-- Whether the compiler holds the value itself, rather than the register.
-- @function luaebpf.emit.frame.abstract:held
-- @treturn boolean
function abstract:held()
	return self.k ~= nil or self.t == NIL
end

---
-- The frame of a function being lowered: the function, the code its lowering emits, and what the walk
-- of its bytecode keeps, the state each instruction is reached with, the loops, the jumps out of them
-- and the stops.
-- @type luaebpf.emit.frame.stackframe
local stackframe = class{}

---
-- Makes a table of a function's fields the frame of its lowering.
-- @function luaebpf.emit.frame.new
-- @tparam table fields `fn`, `proto`, `unit`, `params`, `drop`, `default`, `isprogram`, `name` and
--   `loops`
-- @treturn luaebpf.emit.frame.stackframe
function shared.new(fields)
	local frame = stackframe:new(fields)
	frame.held, frame.holds = {}, 0
	return frame
end

-- the chunk and the line a refusal names, and a stop logs, as Lua's own error spells them
local function where(frame, pc)
	return string.format("%s:%d: ", frame.chunk, frame.proto.lines[pc] or frame.proto.linedefined)
end

---
-- Refuses a construct at its line, as Lua's own error spells one.
-- @function luaebpf.emit.frame.stackframe:refuse
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string reason a format of `string.format`
-- @param ... its arguments
-- @raise `<chunk>:<line>: <reason>`, always
function stackframe:refuse(pc, reason, ...)
	error(where(self, pc) .. string.format(reason, ...), 0)
end

---
-- Refuses a construct at its line, as `refuse` does, where the condition does not hold.
-- @function luaebpf.emit.frame.stackframe:check
-- @tparam integer pc the instruction, whose line a refusal names
-- @param cond the condition, which holds unless it is `false` or `nil`
-- @tparam string reason a format of `string.format`
-- @param ... its arguments, evaluated whether or not the condition holds
-- @raise what `refuse` raises
function stackframe:check(pc, cond, reason, ...)
	if not cond then
		self:refuse(pc, reason, ...)
	end
end

---
-- Refuses a value `name` does not take, naming what it takes and what the value may be.
-- @function luaebpf.emit.frame.stackframe:checktype
-- @tparam integer pc the instruction
-- @param cond whether `name` takes the value
-- @tparam string name what takes the value, a method, a setter or `for`
-- @tparam string expected what it takes, `a number` or `the packet`
-- @tparam[opt] table value the value it is given
-- @raise `<file>:<line>: '<name>' takes <expected>, not a <type>`, `an` before a vowel
function stackframe:checktype(pc, cond, name, expected, value)
	local given = shared.typename(value)
	self:check(pc, cond, "'%s' takes %s, not %s %s", name, expected, given:match("^[aeiou]") and "an" or "a", given)
end

---
-- Refuses a read wider than a byte where the kernel lacks efficient unaligned access: its verifier
-- refuses such a read at an offset it cannot prove aligned, and the compiler refuses every one there
-- rather than prove which it would take.
-- @function luaebpf.emit.frame.stackframe:aligned
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string what the read, as the refusal names it
-- @tparam integer size the bytes it reads
-- @raise `<chunk>:<line>: <what> reads more than a byte, and this kernel lacks efficient unaligned
--   access`
function stackframe:aligned(pc, what, size)
	self:check(pc, size <= 1 or self.unit.unaligned,
		"%s reads more than a byte, and this kernel lacks efficient unaligned access", what)
end

--- The abstract state.
-- @section state

---
-- The join of the value with the one another path carries: the types of both, the compile-time value
-- only where every path agrees on it, the map a lookup came from where the other path agrees on it or
-- is nil, and the codec a view reads with where every path agrees on it.
-- @function luaebpf.emit.frame.abstract:join
-- @tparam luaebpf.emit.frame.abstract other
-- @treturn luaebpf.emit.frame.abstract the value itself where the two are the same
function abstract:join(other)
	if self:same(other) then
		return self
	end
	local map = self.map == other.map and self.map or self.t == NIL and other.map
		or other.t == NIL and self.map or nil
	return shared.value{t = self.t | other.t, k = self.k == other.k and self.k or nil,
		name = self.name == other.name and self.name or nil, map = map,
		codec = self.codec == other.codec and self.codec or nil}
end

---
-- Whether two values of the abstract state are the same value: the same type, constant, map and
-- codec.
-- @function luaebpf.emit.frame.abstract:same
-- @tparam luaebpf.emit.frame.abstract other
-- @treturn boolean
function abstract:same(other)
	return self.t == other.t and self.k == other.k and self.map == other.map and self.codec == other.codec
end

---
-- A copy of an abstract state, which the arm of a branch changes and the other arm does not see.
-- @function luaebpf.emit.frame.copy
-- @tparam table state the abstract state
-- @treturn table
function shared.copy(state)
	local out = {}
	for i, value in pairs(state) do
		out[i] = value
	end
	return out
end

---
-- Records the state an edge carries into an instruction, joined with what other edges carried there,
-- and notes in its `changed` whether that widened it. An edge past the last instruction carries nothing.
-- @function luaebpf.emit.frame.stackframe:reach
-- @tparam integer pc the instruction the edge reaches
-- @tparam table state the abstract state the edge carries
function stackframe:reach(pc, state)
	if pc > #self.proto.code then
		return
	end
	local entry = self.entry[pc]
	if entry == nil then
		self.entry[pc] = shared.copy(state)
		self.changed = true
		return
	end
	for i, value in pairs(state) do
		local previous = entry[i]
		local merged = previous == nil and value or previous:join(value)
		if previous == nil or not previous:same(merged) then
			entry[i] = merged
			self.changed = true
		end
	end
end

--- Lua registers.
-- @section registers

local function spilled(i)
	return i >= NREGS
end

local function offset(i)
	return -SLOT * (i - NREGS + 1 + RESERVED)
end

-- the words above those the lowerings hold: the ones every frame reserves and the Lua registers that spill
local function above(frame)
	return math.max(frame.proto.maxstacksize - NREGS, 0) + RESERVED
end

---
-- The bytes a frame holds: the words it reserves, the Lua registers that spill below them, the words
-- its lowerings hold, and the iterator of each loop the code being emitted is in.
-- @function luaebpf.emit.frame.stackframe:depth
-- @treturn integer
function stackframe:depth()
	return (above(self) + self.holds + #self.loops) * SLOT
end

---
-- Refuses a frame deeper than eBPF allows, at the line that needs it.
-- @function luaebpf.emit.frame.stackframe:stack
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer bytes the depth the line needs
-- @raise `<chunk>:<line>: the function needs <bytes> bytes of stack, over the <limit> eBPF allows`
function stackframe:stack(pc, bytes)
	local limit = self.unit.maxstack
	self:check(pc, bytes <= limit, "the function needs %d bytes of stack, over the %d eBPF allows", bytes, limit)
end

---
-- The word of the frame a lowering keeps a value in from one instruction to another, one per `owner`,
-- below the Lua registers that spill and above the iterators of the loops. A word the frame takes
-- walks the function again, since that walk laid its loops out where the word now sits.
-- @function luaebpf.emit.frame.stackframe:hold
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string owner what the word is kept for, the same at every walk
-- @treturn integer the offset of the word from the frame pointer
-- @raise what `stack` raises, where the word takes the frame past what eBPF allows
function stackframe:hold(pc, owner)
	local word = self.held[owner]
	if word == nil then
		self.holds = self.holds + 1
		word = self.holds
		self.held[owner] = word
		self.changed = true
		self:stack(pc, self:depth())
	end
	return -SLOT * (above(self) + word)
end

---
-- Takes `size` bytes below the frame's deepest word, in whole words, for a call that reads them by
-- address: nothing outlives the call there.
-- @function luaebpf.emit.frame.stackframe:below
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer size the bytes
-- @treturn integer the offset of the lowest of them from the frame pointer
-- @raise what `stack` raises, where they take the frame past what eBPF allows
function stackframe:below(pc, size)
	local bottom = self:depth() + (size + SLOT - 1) // SLOT * SLOT
	self:stack(pc, bottom)
	return -bottom
end

---
-- Takes `size` bytes below the frame, as `below` does, each word zeroed, as `codec:pack` writes padding.
-- @function luaebpf.emit.frame.stackframe:zeroed
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer size the bytes
-- @treturn integer the offset of the lowest of them from the frame pointer
-- @raise what `below` raises
function stackframe:zeroed(pc, size)
	local at = self:below(pc, size)
	for word = 0, (size + SLOT - 1) // SLOT - 1 do
		self.code:storei(insn.reg.FP, at + word * SLOT, 0)
	end
	return at
end

-- the widest store of `left` bytes at `at` the verifier takes, which refuses a store to the stack not
-- aligned to its width
local function piece(at, left)
	for _, width in ipairs(widths) do
		if width <= left and at % width == 0 then
			return width
		end
	end
end

---
-- Stores the low `size` bytes of R1 at `at`, as one store of that width lays them out, in the widest
-- pieces aligned to their width, R2 carrying each piece shifted down out of R1.
-- @function luaebpf.emit.frame.stackframe:storebytes
-- @tparam integer at the offset from the frame pointer
-- @tparam integer size the bytes
function stackframe:storebytes(at, size)
	local done = 0
	while done < size do
		local width = piece(at + done, size - done)
		local shift = (self.unit.bigendian and size - done - width or done) * BYTE
		local src = insn.reg.R1
		if shift ~= 0 then
			src = self:move(insn.reg.R1, insn.reg.R2)
			self.code:alui(insn.alu.RSH, src, shift)
		end
		self.code:store(insn.reg.FP, at + done, src, width)
		done = done + width
	end
end

---
-- The word a Lua register holds, whatever its type: the eBPF register it lives in, or `scratch`, loaded
-- from the frame, where it spills.
-- @function luaebpf.emit.frame.stackframe:fetch
-- @tparam integer i the Lua register
-- @tparam integer scratch the eBPF register a spilled one is loaded into
-- @treturn integer the eBPF register holding the word
function stackframe:fetch(i, scratch)
	if spilled(i) then
		self.code:load(scratch, insn.reg.FP, offset(i))
		return scratch
	end
	return FIRST + i
end

---
-- The value's name quoted, or what the caller says of one with none.
-- @function luaebpf.emit.frame.abstract:named
-- @tparam string otherwise what a value with no name reads as
-- @treturn string
function abstract:named(otherwise)
	return self.name and string.format("'%s'", self.name) or otherwise
end

---
-- Refuses a value the program must test before the kernel reads it: the verifier lets a lookup's
-- pointer be used only where the program has tested it.
-- @function luaebpf.emit.frame.stackframe:tested
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam[opt] table value the value in the abstract state
-- @raise `<chunk>:<line>: '<name>' may be nil here; test it first`, `a value` for one with no name
function stackframe:tested(pc, value)
	if value ~= nil and (value.t & classes.untested) ~= 0 then
		self:refuse(pc, "%s may be nil here; test it first", value:named("a value"))
	end
end

---
-- The word a Lua register holds where its type is a word the kernel holds, as `fetch` reads it.
-- @function luaebpf.emit.frame.stackframe:getreg
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @tparam integer scratch the eBPF register a spilled one is loaded into
-- @treturn integer the eBPF register holding the word
-- @raise `<chunk>:<line>: '<name>' may be nil here; test it first`, and `<chunk>:<line>: a <type> has
--   no value in the kernel here` for a register whose type holds no word or that no path set
function stackframe:getreg(pc, state, i, scratch)
	local value = state[i]
	local mask = value ~= nil and value.t or 0
	self:tested(pc, value)
	self:check(pc, mask ~= 0 and (mask & ~classes.word) == 0, "a %s has no value in the kernel here",
		shared.typename(value))
	return self:fetch(i, scratch)
end

---
-- Lua register `i` := eBPF register `src`.
-- @function luaebpf.emit.frame.stackframe:setreg
-- @tparam integer i the Lua register
-- @tparam integer src the eBPF register
function stackframe:setreg(i, src)
	if spilled(i) then
		self.code:store(insn.reg.FP, offset(i), src)
	else
		self.code:alu(insn.alu.MOV, FIRST + i, src)
	end
end

---
-- Lua register `i` := an integer, which R1 carries on its way where the register spills.
-- @function luaebpf.emit.frame.stackframe:setimm
-- @tparam integer i the Lua register
-- @tparam integer value
function stackframe:setimm(i, value)
	if spilled(i) then
		self.code:set(insn.reg.R1, value)
		self.code:store(insn.reg.FP, offset(i), insn.reg.R1)
	else
		self.code:set(FIRST + i, value)
	end
end

---
-- `dst` := the address of the frame's bytes at `at`, which a call reads through a pointer.
-- @function luaebpf.emit.frame.stackframe:address
-- @tparam integer dst the eBPF register
-- @tparam integer at the offset from the frame pointer
function stackframe:address(dst, at)
	self.code:alu(insn.alu.MOV, dst, insn.reg.FP)
	self.code:alui(insn.alu.ADD, dst, at)
end

---
-- `scratch` := `from`, where they are two eBPF registers.
-- @function luaebpf.emit.frame.stackframe:move
-- @tparam integer from the eBPF register read
-- @tparam integer scratch the eBPF register written
-- @treturn integer `scratch`
function stackframe:move(from, scratch)
	if from ~= scratch then
		self.code:alu(insn.alu.MOV, scratch, from)
	end
	return scratch
end

---
-- Reads a Lua register into a scratch register the caller may then destroy, as `getreg` reads it.
-- @function luaebpf.emit.frame.stackframe:into
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @tparam integer scratch the eBPF register
-- @treturn integer `scratch`
-- @raise what `getreg` raises
function stackframe:into(pc, state, i, scratch)
	return self:move(self:getreg(pc, state, i, scratch), scratch)
end

---
-- Whether a value is a number and nothing else.
-- @function luaebpf.emit.frame.abstract:isinteger
-- @treturn boolean
function abstract:isinteger()
	return self.t == INT
end

---
-- Whether a register holds a number and nothing else: `false` for a register no path set.
-- @function luaebpf.emit.frame.isinteger
-- @tparam[opt] luaebpf.emit.frame.abstract value what the register holds
-- @treturn boolean
function shared.isinteger(value)
	return value ~= nil and value:isinteger()
end

---
-- The truth of a register as Lua reads it: 0 is true, and only false and nil are not. `nil` where the
-- types leave it to a test at run time.
-- @function luaebpf.emit.frame.stackframe:truth
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @treturn boolean|nil
-- @raise `<chunk>:<line>: a <type> has no truth value in a compiled function`
function stackframe:truth(pc, state, i)
	local value = state[i]
	local mask = value ~= nil and value.t or 0
	if mask == INT then
		return true
	end
	if mask == NIL then
		return false
	end
	self:check(pc, mask ~= 0 and (mask & ~(BOOL | NIL | classes.untested)) == 0,
		"a %s has no truth value in a compiled function", shared.typename(value))
	return nil
end

-- the type a register takes of a value the body computed, by its Lua type: none of a float, which
-- the kernel's Lua has not
local holds = {integer = INT, boolean = BOOL, ["nil"] = NIL, table = OTHER, ["function"] = OTHER,
	string = OTHER}

---
-- The type a register takes of a value the body computed or a constant of the function: a number,
-- a boolean and nil their own, a table, a function and a string a compile-time value.
-- @function luaebpf.emit.frame.typeof
-- @param value the value
-- @treturn integer|nil the type's bit, nil for a value no register holds
function shared.typeof(value)
	return holds[math.type(value) or type(value)]
end

---
-- The word the kernel holds of a number, a boolean or nil: the number, 1 for true, 0 for false and nil.
-- @function luaebpf.emit.frame.word
-- @param value the value
-- @treturn integer
function shared.word(value)
	return math.type(value) == "integer" and value or value and 1 or 0
end

---
-- Lua register `i` := a value the file body computed, a constant of the program: only what the kernel
-- can hold takes a register, and a float, which the body's Lua has and the kernel's does not, is not
-- one.
-- @function luaebpf.emit.frame.stackframe:resolve
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @param value the value
-- @tparam[opt] string name what the source calls it, which a refusal names
-- @raise `<chunk>:<line>: '<name>' is a <type>, which a compiled function cannot hold`
function stackframe:resolve(pc, state, i, value, name)
	local kind = shared.typeof(value)
	self:check(pc, kind, "'%s' is a %s, which a compiled function cannot hold", name or "value",
		math.type(value) or type(value))
	if kind ~= OTHER then
		self:setimm(i, shared.word(value))
	end
	state[i] = shared.value{t = kind, k = value, name = name}
end

---
-- A constant of the function, numbered from 0 as an instruction numbers it.
-- @function luaebpf.emit.frame.stackframe:constant
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer i the constant's number
-- @return the constant
-- @raise `<chunk>:<line>: constant #<n> does not exist`
function stackframe:constant(pc, i)
	self:check(pc, i < self.proto.nk, "constant #%d does not exist", i + 1)
	return self.proto.k[i + 1]
end

---
-- Sign-extends the low bytes of `dst` over the register, by a shift pair rather than BPF_MEMSX, which
-- the s390 JIT of v6.6 does not take.
-- @function luaebpf.emit.frame.stackframe:extend
-- @tparam integer dst the eBPF register
-- @tparam integer size the bytes it holds
function stackframe:extend(dst, size)
	local shift = NBITS - size * BYTE
	self.code:alui(insn.alu.LSH, dst, shift)
	self.code:alui(insn.alu.ARSH, dst, shift)
end

-- as lib/struct.lua's codec reads a bitfield, so that a compiled read and an interpreted one agree
local function bitfield(frame, dst, field)
	local code = frame.code
	if field.shift ~= 0 then
		code:alui(insn.alu.RSH, dst, field.shift)
	end
	code:set(insn.reg.R5, field.mask) -- an immediate is 32 bits sign-extended, which a mask may not fit
	code:alu(insn.alu.AND, dst, insn.reg.R5)
	if field.signed then
		code:set(insn.reg.R5, (field.mask >> 1) + 1) -- the sign bit's weight: xor, then subtract, sign-extends

		code:alu(insn.alu.XOR, dst, insn.reg.R5)
		code:alu(insn.alu.SUB, dst, insn.reg.R5)
	end
end

-- a field that is no bitfield, out of its load in dst: swapped where the layout marks it bigendian, a
-- byte having no order and BPF_END taking 2, 4 or 8 of them, and its sign extended where it is signed
local function whole(frame, dst, field)
	if field.bigendian and field.size > 1 then
		frame.code:swap(dst, field.size)
	end
	if field.signed and field.size * BYTE < NBITS then
		frame:extend(dst, field.size)
	end
end

---
-- Lua register `a` := the number a codec reads out of a field's load in R1, named `name`.
-- @function luaebpf.emit.frame.stackframe:decode
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer a the Lua register
-- @tparam table field the field, `{size, signed, bigendian}`, or a bitfield, `{shift, mask, signed}`
-- @tparam[opt] string name what the register is called
function stackframe:decode(state, a, field, name)
	if field.mask ~= nil then
		bitfield(self, insn.reg.R1, field)
	else
		whole(self, insn.reg.R1, field)
	end
	self:setreg(a, insn.reg.R1)
	state[a] = shared.value{t = INT, name = name}
end

--- Loops.
-- @section loops

---
-- Calls a kfunc of a loop's iterator, R1 the address of the iterator, which every one of them takes
-- first.
-- @function luaebpf.emit.frame.stackframe:iterate
-- @tparam string kfunc the kfunc, of `luaebpf.emit.frame.iterator`
-- @tparam table loop the loop, as `enter` gives it
function stackframe:iterate(kfunc, loop)
	self:address(insn.reg.R1, loop.slot)
	self.code:kfunc(kfunc)
end

---
-- Enters the loop of the FORPREP at `pc` and the FORLOOP at `last`, whose iterator takes the word below
-- every other the frame holds while the code between them is emitted.
-- @function luaebpf.emit.frame.stackframe:enter
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer last the FORLOOP
-- @treturn table the loop
-- @raise what `stack` raises, where the iterator's word takes the frame past what eBPF allows
function stackframe:enter(pc, last)
	local loop = {first = pc, last = last, line = self.proto.lines[pc], exits = {}}
	table.insert(self.entered, loop)
	table.insert(self.loops, loop)
	loop.slot = -self:depth()
	self:stack(pc, self:depth())
	return loop
end

---
-- Takes as its `loops` the loops the code at `pc` is in, outermost first.
-- @function luaebpf.emit.frame.stackframe:within
-- @tparam integer pc the instruction, whose line a refusal names
function stackframe:within(pc)
	local loops = {}
	for _, loop in ipairs(self.entered) do
		if loop.first < pc and pc <= loop.last then
			table.insert(loops, loop)
		end
	end
	self.loops = loops
end

---
-- Leaves every loop, as a return does: the destroy of each iterator, innermost first, and what is
-- emitted after them is in none.
-- @function luaebpf.emit.frame.stackframe:leave
function stackframe:leave()
	for i = #self.loops, 1, -1 do
		self:iterate(iterator.destroy, self.loops[i])
	end
	self.loops = {}
end

-- the label a jump to target takes from the loop at level and those around it: a target past its
-- FORLOOP leaves the loop, through the destroy of its iterator, which every jump to that target shares
local function route(frame, level, target, label)
	local loop = frame.loops[level]
	if loop == nil or target <= loop.last then
		return label
	end
	local exit = loop.exits[target]
	if exit == nil then
		exit = {label = frame.code:label(), loop = loop, to = route(frame, level - 1, target, label)}
		loop.exits[target] = exit
		table.insert(frame.routes, exit)
	end
	return exit.label
end

---
-- Emits the destroys a jump out of a loop goes through, each on to the next loop out or to its target.
-- @function luaebpf.emit.frame.stackframe:exits
function stackframe:exits()
	for _, exit in ipairs(self.routes) do
		self.code:source(exit.loop.line)
		self.code:place(exit.label)
		self:iterate(iterator.destroy, exit.loop)
		self.code:jump(exit.to)
	end
end

--- Control flow.
-- @section flow

---
-- The label a jump to an instruction takes from the code being emitted: the instruction's own, or the
-- destroy of the iterator of each loop the jump leaves.
-- @function luaebpf.emit.frame.stackframe:labelof
-- @tparam integer pc the target
-- @treturn integer the label
-- @raise `<chunk>:<line>: a jump leaves the function`
function stackframe:labelof(pc)
	local label = self.labels[pc]
	self:check(pc, label, "a jump leaves the function")
	return route(self, #self.loops, pc, label)
end

---
-- Jumps from the code being emitted to the instruction at `pc`, and carries the state there.
-- @function luaebpf.emit.frame.stackframe:jumpto
-- @tparam integer pc the target
-- @tparam table state the abstract state the jump carries
-- @raise what `labelof` raises
function stackframe:jumpto(pc, state)
	self.code:jump(self:labelof(pc))
	self:reach(pc, state)
end

---
-- The tail taken where the interpreter would raise, through the destroys of the loops the code is in:
-- the error verdict of the program's type in its own frame, and the flag that carries the stop one
-- frame up everywhere else.
-- @function luaebpf.emit.frame.stackframe:abort
-- @treturn integer the label
function stackframe:abort()
	self.aborted = self.aborted or self.code:label()
	return route(self, #self.loops, PAST, self.aborted)
end

---
-- The way out of a check where Lua would raise: a block of its own, which counts the stop and logs the
-- error Lua raises there, `<chunk>:<line>: <reason>`, and then takes the tail `abort` gives the loops the
-- check is in.
-- @function luaebpf.emit.frame.stackframe:stop
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string reason a format of `string.format`
-- @param ... its arguments
-- @treturn integer the label of the block
function stackframe:stop(pc, reason, ...)
	local site = {label = self.code:label(), line = self.proto.lines[pc], after = self:abort(),
		message = where(self, pc) .. string.format(reason, ...) .. "\0"}
	table.insert(self.sites, site)
	return site.label
end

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
	code:store(insn.reg.FP, KEY, insn.reg.R1, INDEX)
	code:map(insn.reg.R1, ERRORS)
	frame:address(insn.reg.R2, KEY)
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
-- @function luaebpf.emit.frame.stackframe:stops
-- @raise what `luaebpf.proto.script` raises, where `linux.bpf` or `linux.ratelimit` is not a kernel
--   script the compiler reads
function stackframe:stops()
	if #self.sites == 0 then
		return
	end
	local code = self.code
	local func, limit = proto.script("linux.bpf").func, proto.script("linux.ratelimit").default
	for _, site in ipairs(self.sites) do
		code:source(site.line)
		code:place(site.label)
		count(self, func, indexof(self.unit.places, site.message))
		window(self, func, limit, site.after)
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
-- @function luaebpf.emit.frame.counts
-- @tparam table places the line of each place, in the order of its entry
-- @treturn table the map, `{name, type, entries, key, value}`, as `luaebpf.maps` holds one
-- @raise what `luaebpf.proto.script` raises, where `linux.bpf` is not a kernel script the compiler
--   reads
function shared.counts(places)
	return {name = ERRORS, type = proto.script("linux.bpf").map_type.PERCPU_ARRAY, entries = #places,
		key = {size = INDEX}, value = {size = SLOT}}
end

---
-- Stops the program where a value it computes passes `size` unsigned bytes, fewer than a register
-- holds, as Lua raises `reason` there.
-- @function luaebpf.emit.frame.stackframe:fitsunsigned
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer src the eBPF register holding the value
-- @tparam integer size the bytes
-- @tparam string reason what the stop logs
function stackframe:fitsunsigned(pc, src, size, reason)
	local code = self.code
	code:alu(insn.alu.MOV, insn.reg.R5, src)
	code:alui(insn.alu.RSH, insn.reg.R5, size * BYTE)
	code:branchi(insn.jump.JNE, insn.reg.R5, 0, self:stop(pc, reason))
end

---
-- Stops the program where a value it computes passes what a spec narrower than a word holds, its
-- `size` bytes of its sign, as `string.pack` raises there.
-- @function luaebpf.emit.frame.stackframe:fits
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer src the eBPF register holding the value
-- @tparam table spec `{size, signed}`
function stackframe:fits(pc, src, spec)
	if spec.size * BYTE == NBITS then
		return
	end
	if not spec.signed then
		return self:fitsunsigned(pc, src, spec.size, "unsigned overflow")
	end
	local code = self.code
	code:alu(insn.alu.MOV, insn.reg.R5, src)
	self:extend(insn.reg.R5, spec.size)
	code:branch(insn.jump.JNE, insn.reg.R5, src, self:stop(pc, "integer overflow"))
end

---
-- Refuses a value the compiler holds that `string.pack` raises on with `format`, as it raises where the
-- kernel's `bpf.map` packs a key or a value.
-- @function luaebpf.emit.frame.stackframe:packable
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string format the `string.pack` format
-- @tparam integer value the value
-- @tparam string what what the value is, `map key`
-- @raise `<chunk>:<line>: the <what> <value> does not fit '<format>'`
function stackframe:packable(pc, format, value, what)
	self:check(pc, pcall(string.pack, format, value), "the %s %d does not fit '%s'", what, value, format)
end

-- the string.pack item of a field, which a refusal names
local function item(field)
	return (field.signed and "i" or "I") .. field.size
end

---
-- Stores the number in R1 as `codec:pack` packs a field of the struct at `at`: held to the field's width
-- and sign, and most significant byte first where the layout marks it `bigendian`.
-- @function luaebpf.emit.frame.stackframe:packfield
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer at the offset of the struct from the frame pointer
-- @tparam table field the field, `{offset, size, signed, bigendian}`
-- @tparam integer|boolean held the number the compiler holds for it, else `true`
-- @tparam string what what a refusal calls the number, `map key field 'proto'`
-- @raise what `packable` raises
function stackframe:packfield(pc, at, field, held, what)
	if held == true then
		self:fits(pc, insn.reg.R1, field)
	else
		self:packable(pc, item(field), held, what)
	end
	if field.bigendian and field.size > 1 then
		self.code:swap(insn.reg.R1, field.size)
	end
	self:storebytes(at + field.offset, field.size)
end

---
-- The target of the JMP at `pc`, which a test's instruction is followed by.
-- @function luaebpf.emit.frame.stackframe:jumptarget
-- @tparam integer pc the JMP
-- @treturn integer the target
-- @raise `<chunk>:<line>: a test is not followed by a jump`, at the test's line, and
--   `<chunk>:<line>: 'while', 'repeat' and a 'goto' backwards are not compiled yet`
function stackframe:jumptarget(pc)
	local ins = self.proto.code[pc]
	self:check(pc - 1, ins ~= nil and ins.op == proto.opcodes.JMP, "a test is not followed by a jump")
	local target = pc + ins.sj + 1
	self:check(pc, target > pc, "'while', 'repeat' and a 'goto' backwards are not compiled yet")
	return target
end

---
-- The test of a word the kernel answered against `word`, its nil: `found` narrows the register on the
-- arm that found another, the other arm holds nil's zero word, and `taken` is whether the opcode's
-- jump is the former. Each arm carries its state to its target.
-- @function luaebpf.emit.frame.stackframe:narrow
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table ins the instruction, as `luaebpf.proto` decodes it
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer word what the kernel answers where Lua has nil
-- @tparam boolean taken whether the opcode's jump is the arm that found a value
-- @tparam function found `found(frame, pc, state, i, value)`, the narrowing of register `i` on that arm
-- @treturn boolean `false`, the state carried
-- @raise what `jumptarget` and `labelof` raise
function stackframe:narrow(pc, ins, state, word, taken, found)
	local code, value = self.code, state[ins.a]
	local target = self:jumptarget(pc + 1)
	local hit = taken and target or pc + 2
	local miss = taken and pc + 2 or target
	local absent = code:label()
	code:branchi(insn.jump.JEQ, self:fetch(ins.a, insn.reg.R1), word, absent)
	local narrowed = shared.copy(state)
	found(self, pc, narrowed, ins.a, value)
	self:jumpto(hit, narrowed)
	code:place(absent)
	if word ~= 0 then
		self:setimm(ins.a, 0)
	end
	state[ins.a] = shared.value{t = NIL, name = value.name}
	self:jumpto(miss, state)
	return false
end

---
-- Whether a register holds an optional number the program has not tested, alone or joined with another
-- type.
-- @function luaebpf.emit.frame.isoptional
-- @tparam[opt] luaebpf.emit.frame.abstract value what the register holds
-- @treturn boolean
function shared.isoptional(value)
	return value ~= nil and (value.t & classes.optional) ~= 0
end

-- the optional the arm that found one holds, a number from here on
local function number(_, _, state, register, value)
	state[register] = shared.value{t = INT, name = value.name}
end

---
-- Narrows an optional number where the program tests it: `if v then` and `v == nil` compare it with
-- `ABSENT`, its nil.
-- @function luaebpf.emit.frame.stackframe:testoptional
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table ins the instruction, as `luaebpf.proto` decodes it
-- @tparam table state the abstract state, a value per Lua register
-- @tparam boolean taken whether the opcode's jump is the arm that found a number
-- @treturn boolean `false`, the state carried
-- @raise `<chunk>:<line>: '<name>' joined another value here, whose nil is 0 and not -1; test it before
--   the paths join`, `a <type>` for one with no name, and what `narrow` raises
function stackframe:testoptional(pc, ins, state, taken)
	local value = state[ins.a]
	local optional = shared.value{t = value.t & classes.optional}
	self:check(pc, value:exact(),
		"%s joined another value here, whose nil is 0 and not -1; test it before the paths join",
		value:named("a " .. optional:typename()))
	return self:narrow(pc, ins, state, ABSENT, taken, number)
end

return shared

