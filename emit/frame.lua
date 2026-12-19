--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- What every lowering shares: the declaration of a type a Lua register may hold, and the four
-- `resolve` gives, the words each frame reserves and those a lowering holds, the abstract state the
-- walk carries along each edge, where a Lua register lives, the loops whose iterator a jump out of
-- them destroys, the jumps, and the way out of a check that stops the program, which counts the stop
-- at its place and logs the error Lua raises there.
-- @module luaebpf.emit.frame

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
}

-- what each type does under the opcodes that read a value of it, by its bit, and the kinds of its
-- values a lowering tells apart by what the state holds of one
local declared = {}

local nextbit = 1

---
-- Declares what a Lua register may hold, a bit each, by the lowering whose code first gives a register
-- that type, so a construct adds its own without editing a list every lowering shares, with what a
-- value of it does under each opcode that reads it. A handler is keyed by the opcode's name and called
-- as `handler(f, pc, ins, state, value)`, `value` the one the opcode reads: the container of
-- `GETTABUP`, `SETTABUP`, `GETFIELD`, `SETFIELD`, `GETI`, `GETTABLE`, `SETI` and `SETTABLE`, a field's
-- name following it for `GETTABUP` and `GETFIELD`, the receiver of `SELF`, the operand of `LEN` and the
-- callee of `CALL`; `method`, the call of a method `SELF` read off the value, is called with the
-- method, which carries the value as `recv`. An opcode does its own with a value whose type declares
-- no handler for it.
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
		if classes[class] == nil then
			error(string.format("'%s' is not a class the frame reads", class), 2)
		end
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

local frame = {
	NREGS = NREGS, SLOT = SLOT, NBITS = NBITS, BYTE = BYTE, RESERVED = RESERVED, ABORTED = ABORTED,
	CALLER = CALLER, KEY = KEY, VALUE = VALUE, INT = INT, BOOL = BOOL, NIL = NIL, OTHER = OTHER,
	ERRORS = ERRORS, classes = classes, type = newtype, typenames = typenames, iterator = iterator,
}

---
-- Tells apart, among the values of a type, those a lowering reads in a way of its own: a value of the
-- type that `is` answers true for reads by `reads` in place of its type's handlers. A table the body
-- holds is a compile-time value whether it is a map, a codec or a runtime, and a lookup is a map value
-- whether or not its map holds a struct, while the name a refusal gives the value, and the join, read
-- the type alone. The kinds of a type are tried in the order they were declared.
-- @function luaebpf.emit.frame.kind
-- @tparam integer bit the type
-- @tparam function is whether a value of the type is of the kind, handed the value
-- @tparam table reads the handlers of the kind, as `luaebpf.emit.frame.type` takes them
function frame.kind(bit, is, reads)
	table.insert(declared[bit].kinds, {is = is, reads = reads})
end

---
-- The handler a value's type, or its kind, declares for an opcode that reads the value: `nil` for an
-- undefined value, for a register a join left with several types, and for a type or a kind that
-- declares none, where the opcode does what it does with any other value.
-- @function luaebpf.emit.frame.handler
-- @tparam[opt] table value the value in the abstract state
-- @tparam string op the opcode's name, `GETFIELD`, or `method` for the call of a method read off it
-- @treturn function|nil the handler
function frame.handler(value, op)
	local of = value ~= nil and declared[value.t] or nil
	if of == nil then
		return nil
	end
	for _, kind in ipairs(of.kinds) do
		if kind.is(value) then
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
-- The name a refusal gives a value: the Lua type of one the compiler holds, its type's name, a join's
-- as the type it holds first and what else it may be, nil last, so that a refusal never names it as
-- one type, or `undefined value`.
-- @function luaebpf.emit.frame.typename
-- @tparam[opt] table value the value in the abstract state
-- @treturn string
local function typename(value)
	if value == nil then
		return "undefined value"
	end
	if value.t == OTHER and value.k ~= nil then
		return type(value.k)
	end
	return typenames[value.t] or joinname(value.t)
end
frame.typename = typename

---
-- Whether a value's type names one Lua type. A join widens a register to several, and the bits say
-- which for none of them: false, nil and the integer zero are one word.
-- @function luaebpf.emit.frame.exact
-- @tparam[opt] table value the value in the abstract state
-- @treturn boolean
local function exact(value)
	local mask = value ~= nil and value.t or 0
	return mask ~= 0 and (mask & (mask - 1)) == 0
end
frame.exact = exact

-- the chunk and the line a refusal names, and a stop logs, as Lua's own error spells them
local function where(f, pc)
	return string.format("%s:%d: ", f.chunk, f.proto.lines[pc] or f.proto.linedefined)
end

---
-- Refuses a construct at its line, as Lua's own error spells one.
-- @function luaebpf.emit.frame.refuse
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string reason a format of `string.format`
-- @param ... its arguments
-- @raise `<chunk>:<line>: <reason>`, always
local function refuse(f, pc, reason, ...)
	error(where(f, pc) .. string.format(reason, ...), 0)
end
frame.refuse = refuse

---
-- Refuses a read wider than a byte where the kernel lacks efficient unaligned access: its verifier
-- refuses such a read at an offset it cannot prove aligned, and the compiler refuses every one there
-- rather than prove which it would take.
-- @function luaebpf.emit.frame.aligned
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string what the read, as the refusal names it
-- @tparam integer size the bytes it reads
-- @raise `<chunk>:<line>: <what> reads more than a byte, and this kernel lacks efficient unaligned
--   access`
local function aligned(f, pc, what, size)
	if size > 1 and not f.unit.unaligned then
		refuse(f, pc, "%s reads more than a byte, and this kernel lacks efficient unaligned access", what)
	end
end
frame.aligned = aligned

--- @section the abstract state

-- whether every field of a map key one set names, the other names with the same value
local function subset(a, b)
	for name, value in pairs(a) do
		if b[name] ~= value then
			return false
		end
	end
	return true
end

-- whether two sets of a map key's fields name the same fields with the same values
local function samefields(a, b)
	if a == nil or b == nil then
		return a == b
	end
	return subset(a, b) and subset(b, a)
end

local function same(a, b)
	if a == nil or b == nil then
		return a == b
	end
	return a.t == b.t and a.k == b.k and a.map == b.map and a.codec == b.codec and a.site == b.site
		and samefields(a.given, b.given)
end

-- the fields of a map key every path gave, each with the value the compiler holds where every path
-- agrees on it, and true where it does not
local function meet(a, b)
	if a == nil or b == nil then
		return nil
	end
	local given = {}
	for name, value in pairs(a) do
		if b[name] ~= nil then
			given[name] = b[name] == value and value or true
		end
	end
	return given
end

-- the join of two abstract values: the types of both, the compile-time value only where every
-- path agrees on it, the map a lookup came from where the other path agrees on it or is nil, the
-- codec a view reads with, and the constructor a map key comes from, where every path agrees on it,
-- and the fields of that key every path gave
local function join(a, b)
	if a == nil or b == nil then
		return a or b
	end
	if same(a, b) then
		return a
	end
	local map = a.map == b.map and a.map or a.t == NIL and b.map or b.t == NIL and a.map or nil
	local site = a.site == b.site and a.site or nil
	return {t = a.t | b.t, k = a.k == b.k and a.k or nil, name = a.name == b.name and a.name or nil,
		map = map, codec = a.codec == b.codec and a.codec or nil, site = site,
		given = site ~= nil and meet(a.given, b.given) or nil}
end

---
-- A copy of an abstract state, which the arm of a branch changes and the other arm does not see.
-- @function luaebpf.emit.frame.copy
-- @tparam table state the abstract state
-- @treturn table
local function copy(state)
	local out = {}
	for i, value in pairs(state) do
		out[i] = value
	end
	return out
end
frame.copy = copy

---
-- Records the state an edge carries into an instruction, joined with what other edges carried there,
-- and notes in `f.changed` whether that widened it. An edge past the last instruction carries nothing.
-- @function luaebpf.emit.frame.reach
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction the edge reaches
-- @tparam table state the abstract state the edge carries
local function reach(f, pc, state)
	if pc > #f.proto.code then
		return
	end
	local entry = f.entry[pc]
	if entry == nil then
		f.entry[pc] = copy(state)
		f.changed = true
		return
	end
	for i, value in pairs(state) do
		local merged = join(entry[i], value)
		if not same(entry[i], merged) then
			entry[i] = merged
			f.changed = true
		end
	end
end
frame.reach = reach

--- @section Lua registers

local function spilled(i)
	return i >= NREGS
end

local function offset(i)
	return -SLOT * (i - NREGS + 1 + RESERVED)
end

-- the words above those the lowerings hold: the ones every frame reserves and the Lua registers that spill
local function above(f)
	return math.max(f.proto.maxstacksize - NREGS, 0) + RESERVED
end

---
-- The bytes a frame holds: the words it reserves, the Lua registers that spill below them, the words
-- its lowerings hold, and the iterator of each loop the code being emitted is in.
-- @function luaebpf.emit.frame.depth
-- @tparam table f the frame of the function being lowered
-- @treturn integer
local function depth(f)
	return (above(f) + f.holds + #f.loops) * SLOT
end
frame.depth = depth

---
-- Refuses a frame deeper than eBPF allows, at the line that needs it.
-- @function luaebpf.emit.frame.stack
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer bytes the depth the line needs
-- @raise `<chunk>:<line>: the function needs <bytes> bytes of stack, over the <limit> eBPF allows`
local function stack(f, pc, bytes)
	local limit = f.unit.maxstack
	if bytes > limit then
		refuse(f, pc, "the function needs %d bytes of stack, over the %d eBPF allows", bytes, limit)
	end
end
frame.stack = stack

---
-- The word of the frame a lowering keeps a value in from one instruction to another, one per `owner`:
-- below the Lua registers that spill and above the iterators of the loops, at the same offset at every
-- walk. The frame takes a word where `owner` first asks for one, which walks the function again, since
-- the code of a walk that deepened the frame laid out its loops above that word.
-- @function luaebpf.emit.frame.hold
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @param owner what the word is kept for, a string the same at every walk
-- @treturn integer the offset of the word from the frame pointer
-- @raise what `stack` raises, where the word takes the frame past what eBPF allows
local function hold(f, pc, owner)
	local word = f.held[owner]
	if word == nil then
		f.holds = f.holds + 1
		word = f.holds
		f.held[owner] = word
		f.changed = true
		stack(f, pc, depth(f))
	end
	return -SLOT * (above(f) + word)
end
frame.hold = hold

---
-- The word a Lua register holds, whatever its type: the eBPF register it lives in, or `scratch`, loaded
-- from the frame, where it spills.
-- @function luaebpf.emit.frame.fetch
-- @tparam table f the frame of the function being lowered
-- @tparam integer i the Lua register
-- @tparam integer scratch the eBPF register a spilled one is loaded into
-- @treturn integer the eBPF register holding the word
local function fetch(f, i, scratch)
	if spilled(i) then
		f.code:load(scratch, insn.reg.FP, offset(i))
		return scratch
	end
	return FIRST + i
end
frame.fetch = fetch

---
-- The value's name quoted, or what the caller says of one with none.
-- @function luaebpf.emit.frame.named
-- @tparam table value the value in the abstract state
-- @tparam string otherwise what a value with no name reads as
-- @treturn string
local function named(value, otherwise)
	return value.name and string.format("'%s'", value.name) or otherwise
end
frame.named = named

---
-- Refuses a value the program must test before the kernel reads it: the verifier lets a lookup's
-- pointer be used only where the program has tested it.
-- @function luaebpf.emit.frame.tested
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam[opt] table value the value in the abstract state
-- @raise `<chunk>:<line>: '<name>' may be nil here; test it first`, `a value` for one with no name
local function tested(f, pc, value)
	if value ~= nil and (value.t & classes.untested) ~= 0 then
		refuse(f, pc, "%s may be nil here; test it first", named(value, "a value"))
	end
end
frame.tested = tested

---
-- The word a Lua register holds where its type is a word the kernel holds, as `fetch` reads it.
-- @function luaebpf.emit.frame.getreg
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @tparam integer scratch the eBPF register a spilled one is loaded into
-- @treturn integer the eBPF register holding the word
-- @raise `<chunk>:<line>: '<name>' may be nil here; test it first`, and `<chunk>:<line>: a <type> has
--   no value in the kernel here` for a register whose type holds no word or that no path set
local function getreg(f, pc, state, i, scratch)
	local value = state[i]
	local mask = value ~= nil and value.t or 0
	tested(f, pc, value)
	if mask == 0 or (mask & ~classes.word) ~= 0 then
		refuse(f, pc, "a %s has no value in the kernel here", typename(value))
	end
	return fetch(f, i, scratch)
end
frame.getreg = getreg

---
-- Lua register `i` := eBPF register `src`.
-- @function luaebpf.emit.frame.setreg
-- @tparam table f the frame of the function being lowered
-- @tparam integer i the Lua register
-- @tparam integer src the eBPF register
local function setreg(f, i, src)
	if spilled(i) then
		f.code:store(insn.reg.FP, offset(i), src)
	else
		f.code:alu(insn.alu.MOV, FIRST + i, src)
	end
end
frame.setreg = setreg

---
-- Lua register `i` := an integer, which R1 carries on its way where the register spills.
-- @function luaebpf.emit.frame.setimm
-- @tparam table f the frame of the function being lowered
-- @tparam integer i the Lua register
-- @tparam integer value
local function setimm(f, i, value)
	if spilled(i) then
		f.code:set(insn.reg.R1, value)
		f.code:store(insn.reg.FP, offset(i), insn.reg.R1)
	else
		f.code:set(FIRST + i, value)
	end
end
frame.setimm = setimm

---
-- `dst` := the address of the frame's bytes at `at`, which a call reads through a pointer.
-- @function luaebpf.emit.frame.address
-- @tparam table f the frame of the function being lowered
-- @tparam integer dst the eBPF register
-- @tparam integer at the offset from the frame pointer
local function address(f, dst, at)
	f.code:alu(insn.alu.MOV, dst, insn.reg.FP)
	f.code:alui(insn.alu.ADD, dst, at)
end
frame.address = address

---
-- `scratch` := `from`, where they are two eBPF registers.
-- @function luaebpf.emit.frame.move
-- @tparam table f the frame of the function being lowered
-- @tparam integer from the eBPF register read
-- @tparam integer scratch the eBPF register written
-- @treturn integer `scratch`
local function move(f, from, scratch)
	if from ~= scratch then
		f.code:alu(insn.alu.MOV, scratch, from)
	end
	return scratch
end
frame.move = move

---
-- Reads a Lua register into a scratch register the caller may then destroy, as `getreg` reads it.
-- @function luaebpf.emit.frame.into
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @tparam integer scratch the eBPF register
-- @treturn integer `scratch`
-- @raise what `getreg` raises
local function into(f, pc, state, i, scratch)
	return move(f, getreg(f, pc, state, i, scratch), scratch)
end
frame.into = into

---
-- Whether a value is a number and nothing else.
-- @function luaebpf.emit.frame.isinteger
-- @tparam[opt] table value the value in the abstract state
-- @treturn boolean
local function isinteger(value)
	return value ~= nil and value.t == INT
end
frame.isinteger = isinteger

---
-- Lua register `i` := a value the file body computed, a constant of the program: only what the kernel
-- can hold takes a register, and a float, which the body's Lua has and the kernel's does not, is not
-- one.
-- @function luaebpf.emit.frame.resolve
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer i the Lua register
-- @param value the value
-- @tparam[opt] string name what the source calls it, which a refusal names
-- @raise `<chunk>:<line>: '<name>' is a <type>, which a compiled function cannot hold`
local function resolve(f, pc, state, i, value, name)
	local kind = math.type(value) or type(value)
	if kind == "integer" then
		setimm(f, i, value)
		state[i] = {t = INT, k = value, name = name}
	elseif kind == "boolean" then
		setimm(f, i, value and 1 or 0)
		state[i] = {t = BOOL, k = value, name = name}
	elseif value == nil then
		setimm(f, i, 0)
		state[i] = {t = NIL, name = name}
	elseif kind == "table" or kind == "function" or kind == "string" then
		state[i] = {t = OTHER, k = value, name = name}
	else
		refuse(f, pc, "'%s' is a %s, which a compiled function cannot hold", name or "value", kind)
	end
end
frame.resolve = resolve

---
-- A constant of the function, numbered from 0 as an instruction numbers it.
-- @function luaebpf.emit.frame.constant
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer i the constant's number
-- @return the constant
-- @raise `<chunk>:<line>: constant #<n> does not exist`
local function constant(f, pc, i)
	if i >= f.proto.nk then
		refuse(f, pc, "constant #%d does not exist", i + 1)
	end
	return f.proto.k[i + 1]
end
frame.constant = constant

---
-- Sign-extends the low bytes of `dst` over the register, by a shift pair rather than BPF_MEMSX, which
-- the s390 JIT of v6.6 does not take.
-- @function luaebpf.emit.frame.extend
-- @tparam table f the frame of the function being lowered
-- @tparam integer dst the eBPF register
-- @tparam integer size the bytes it holds
local function extend(f, dst, size)
	local shift = NBITS - size * BYTE
	f.code:alui(insn.alu.LSH, dst, shift)
	f.code:alui(insn.alu.ARSH, dst, shift)
end
frame.extend = extend

-- as lib/struct.lua's codec reads a bitfield, so that a compiled read and an interpreted one agree
local function bitfield(f, dst, field)
	local code = f.code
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
local function whole(f, dst, field)
	if field.bigendian and field.size > 1 then
		f.code:swap(dst, field.size)
	end
	if field.signed and field.size * BYTE < NBITS then
		extend(f, dst, field.size)
	end
end

---
-- Lua register `a` := the number a codec reads out of a field's load in R1, named `name`.
-- @function luaebpf.emit.frame.decode
-- @tparam table f the frame of the function being lowered
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer a the Lua register
-- @tparam table field the field, `{size, signed, bigendian}`, or a bitfield, `{shift, mask, signed}`
-- @tparam[opt] string name what the register is called
local function decode(f, state, a, field, name)
	if field.mask ~= nil then
		bitfield(f, insn.reg.R1, field)
	else
		whole(f, insn.reg.R1, field)
	end
	setreg(f, a, insn.reg.R1)
	state[a] = {t = INT, name = name}
end
frame.decode = decode

--- @section loops

---
-- Calls a kfunc of a loop's iterator, R1 the address of the iterator, which every one of them takes
-- first.
-- @function luaebpf.emit.frame.iterate
-- @tparam table f the frame of the function being lowered
-- @tparam string kfunc the kfunc, of `luaebpf.emit.frame.iterator`
-- @tparam table loop the loop, as `enter` gives it
local function iterate(f, kfunc, loop)
	address(f, insn.reg.R1, loop.slot)
	f.code:kfunc(kfunc)
end
frame.iterate = iterate

---
-- Enters the loop of the FORPREP at `pc` and the FORLOOP at `last`, whose iterator takes the word below
-- every other the frame holds while the code between them is emitted.
-- @function luaebpf.emit.frame.enter
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer last the FORLOOP
-- @treturn table the loop
-- @raise what `stack` raises, where the iterator's word takes the frame past what eBPF allows
local function enter(f, pc, last)
	local loop = {first = pc, last = last, line = f.proto.lines[pc], exits = {}}
	table.insert(f.entered, loop)
	table.insert(f.loops, loop)
	loop.slot = -depth(f)
	stack(f, pc, depth(f))
	return loop
end
frame.enter = enter

---
-- Takes as `f.loops` the loops the code at `pc` is in, outermost first.
-- @function luaebpf.emit.frame.within
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
local function within(f, pc)
	local loops = {}
	for _, loop in ipairs(f.entered) do
		if loop.first < pc and pc <= loop.last then
			table.insert(loops, loop)
		end
	end
	f.loops = loops
end
frame.within = within

---
-- Leaves every loop, as a return does: the destroy of each iterator, innermost first, and what is
-- emitted after them is in none.
-- @function luaebpf.emit.frame.leave
-- @tparam table f the frame of the function being lowered
local function leave(f)
	for i = #f.loops, 1, -1 do
		iterate(f, iterator.destroy, f.loops[i])
	end
	f.loops = {}
end
frame.leave = leave

-- the label a jump to target takes from the loop at level and those around it: a target past its
-- FORLOOP leaves the loop, through the destroy of its iterator, which every jump to that target shares
local function route(f, level, target, label)
	local loop = f.loops[level]
	if loop == nil or target <= loop.last then
		return label
	end
	local exit = loop.exits[target]
	if exit == nil then
		exit = {label = f.code:label(), loop = loop, to = route(f, level - 1, target, label)}
		loop.exits[target] = exit
		table.insert(f.exits, exit)
	end
	return exit.label
end

---
-- Emits the destroys a jump out of a loop goes through, each on to the next loop out or to its target.
-- @function luaebpf.emit.frame.exits
-- @tparam table f the frame of the function being lowered
local function exits(f)
	for _, exit in ipairs(f.exits) do
		f.code:source(exit.loop.line)
		f.code:place(exit.label)
		iterate(f, iterator.destroy, exit.loop)
		f.code:jump(exit.to)
	end
end
frame.exits = exits

--- @section control flow

---
-- The label a jump to an instruction takes from the code being emitted: the instruction's own, or the
-- destroy of the iterator of each loop the jump leaves.
-- @function luaebpf.emit.frame.labelof
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the target
-- @treturn integer the label
-- @raise `<chunk>:<line>: a jump leaves the function`
local function labelof(f, pc)
	local label = f.labels[pc]
	if label == nil then
		refuse(f, pc, "a jump leaves the function")
	end
	return route(f, #f.loops, pc, label)
end
frame.labelof = labelof

---
-- The tail taken where the interpreter would raise, through the destroys of the loops the code is in:
-- the error verdict of the program's type in its own frame, and the flag that carries the stop one
-- frame up everywhere else.
-- @function luaebpf.emit.frame.abort
-- @tparam table f the frame of the function being lowered
-- @treturn integer the label
local function abort(f)
	if f.aborted == nil then
		f.aborted = f.code:label()
	end
	return route(f, #f.loops, PAST, f.aborted)
end
frame.abort = abort

---
-- The way out of a check where Lua would raise: a block of its own, which counts the stop and logs the
-- error Lua raises there, `<chunk>:<line>: <reason>`, and then takes the tail `abort` gives the loops the
-- check is in.
-- @function luaebpf.emit.frame.stop
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam string reason a format of `string.format`
-- @param ... its arguments
-- @treturn integer the label of the block
local function stop(f, pc, reason, ...)
	local site = {label = f.code:label(), line = f.proto.lines[pc], after = abort(f),
		message = where(f, pc) .. string.format(reason, ...) .. "\0"}
	table.insert(f.stops, site)
	return site.label
end
frame.stop = stop

-- R1 := the window, opened again where more than DEFAULT_RATELIMIT_INTERVAL jiffies passed since it
-- opened, as ___ratelimit opens its own, and the jump to `spent` where it logged its burst already
local function window(f, func, limit, spent)
	local code, counted = f.code, f.code:label()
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
local function count(f, func, index)
	local code, counted = f.code, f.code:label()
	code:set(insn.reg.R1, index)
	code:store(insn.reg.FP, KEY, insn.reg.R1, INDEX)
	code:map(insn.reg.R1, ERRORS)
	address(f, insn.reg.R2, KEY)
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
-- @function luaebpf.emit.frame.stops
-- @tparam table f the frame of the function being lowered
-- @raise what `luaebpf.proto.script` raises, where `linux.bpf` or `linux.ratelimit` is not a kernel
--   script the compiler reads
local function stops(f)
	if #f.stops == 0 then
		return
	end
	local code = f.code
	local func, limit = proto.script("linux.bpf").func, proto.script("linux.ratelimit").default
	for _, site in ipairs(f.stops) do
		code:source(site.line)
		code:place(site.label)
		count(f, func, indexof(f.unit.places, site.message))
		window(f, func, limit, site.after)
		code:data(insn.reg.R1, FORMAT)
		code:set(insn.reg.R2, #FORMAT)
		code:data(insn.reg.R3, site.message)
		code:helper(func.trace_printk)
		code:jump(site.after)
	end
end
frame.stops = stops

---
-- The map the object's stops count in: a u64 per place and CPU, each CPU adding to its own, so two
-- that stop at one place at once lose neither (Documentation/bpf/map_array.rst).
-- @function luaebpf.emit.frame.counts
-- @tparam table places the line of each place, in the order of its entry
-- @treturn table the map, `{name, type, entries, key, value}`, as `luaebpf.maps` holds one
-- @raise what `luaebpf.proto.script` raises, where `linux.bpf` is not a kernel script the compiler
--   reads
local function counts(places)
	return {name = ERRORS, type = proto.script("linux.bpf").map_type.PERCPU_ARRAY, entries = #places,
		key = {size = INDEX}, value = {size = SLOT}}
end
frame.counts = counts

---
-- Stops the program where a value it computes passes `size` unsigned bytes, fewer than a register
-- holds, as Lua raises `reason` there.
-- @function luaebpf.emit.frame.fitsunsigned
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam integer src the eBPF register holding the value
-- @tparam integer size the bytes
-- @tparam string reason what the stop logs
local function fitsunsigned(f, pc, src, size, reason)
	local code = f.code
	code:alu(insn.alu.MOV, insn.reg.R5, src)
	code:alui(insn.alu.RSH, insn.reg.R5, size * BYTE)
	code:branchi(insn.jump.JNE, insn.reg.R5, 0, stop(f, pc, reason))
end
frame.fitsunsigned = fitsunsigned

---
-- The target of the JMP at `pc`, which a test's instruction is followed by.
-- @function luaebpf.emit.frame.jumptarget
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the JMP
-- @treturn integer the target
-- @raise `<chunk>:<line>: a test is not followed by a jump`, at the test's line, and
--   `<chunk>:<line>: 'while', 'repeat' and a 'goto' backwards are not compiled yet`
local function jumptarget(f, pc)
	local ins = f.proto.code[pc]
	if ins == nil or ins.op ~= proto.opcodes.JMP then
		refuse(f, pc - 1, "a test is not followed by a jump")
	end
	local target = pc + ins.sj + 1
	if target <= pc then
		refuse(f, pc, "'while', 'repeat' and a 'goto' backwards are not compiled yet")
	end
	return target
end
frame.jumptarget = jumptarget

---
-- The test of a word the kernel answered against `word`, its nil: `found` narrows the register on the
-- arm that found another, the other arm holds nil's zero word, and `taken` is whether the opcode's
-- jump is the former. Each arm carries its state to its target.
-- @function luaebpf.emit.frame.narrow
-- @tparam table f the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table ins the instruction, as `luaebpf.proto` decodes it
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer word what the kernel answers where Lua has nil
-- @tparam boolean taken whether the opcode's jump is the arm that found a value
-- @tparam function found `found(f, pc, state, i, value)`, the narrowing of register `i` on that arm
-- @treturn boolean `false`, the state carried
-- @raise what `jumptarget` and `labelof` raise
local function narrow(f, pc, ins, state, word, taken, found)
	local code, value = f.code, state[ins.a]
	local target = jumptarget(f, pc + 1)
	local hit = taken and target or pc + 2
	local miss = taken and pc + 2 or target
	local absent = code:label()
	code:branchi(insn.jump.JEQ, fetch(f, ins.a, insn.reg.R1), word, absent)
	local narrowed = copy(state)
	found(f, pc, narrowed, ins.a, value)
	code:jump(labelof(f, hit))
	reach(f, hit, narrowed)
	code:place(absent)
	if word ~= 0 then
		setimm(f, ins.a, 0)
	end
	code:jump(labelof(f, miss))
	state[ins.a] = {t = NIL, name = value.name}
	reach(f, miss, state)
	return false
end
frame.narrow = narrow

return frame

