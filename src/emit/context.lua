--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The context proxy: a method of the context is lowered by the function of the kind its program's
-- constructor names for it. One reads the field of the context struct the method maps to, at the offset
-- the kernel's BTF lays that field out at, one stores there first the value a setter is called with, and
-- one answers a number the context may lack, nil where the field that says whether the context has it is
-- 0, or, called with nil, clears it through a helper. The packet the context gives is `luaebpf.emit.packet`'s.
-- @module luaebpf.emit.context

local insn     = require("luaebpf.insn")
local proto    = require("luaebpf.proto")
local vmlinux  = require("bpf.vmlinux")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")

-- what each opcode that reads a value does of the context, declared in place below
local reads = {}

local ANSWER <const> = abstract.type("context answer", "word", "untested", "optional")

-- the arguments of a method given a value, the receiver and the value; the B of OP_CALL is one more than
-- a call's arguments
local VALUEARGS <const> = 2

local context = {}

---
-- The type of a register that holds the context.
-- @field luaebpf.emit.context.CTX
context.CTX = abstract.type("context", "proxy", reads)

---
-- What a method of the context does, a function per kind, which the method's row in the context's table
-- names, called as `lower(frame, pc, ins, state, name, row)`, `name` the method's. `luaebpf.emit.packet`
-- adds `packet`, since the packet is read through the context.
-- @field luaebpf.emit.context.kinds
context.kinds = {}

---
-- The kernel's own layout of the context struct, from its BTF, read once per program.
-- @function luaebpf.emit.context.layout
-- @tparam table frame the frame of the function being lowered
-- @treturn table the fields of the struct, as `bpf.vmlinux.layout` gives each, by name
function context.layout(frame)
	local unit = frame.unit
	if unit.layout == nil then
		unit.layout = {}
		for _, field in ipairs(vmlinux.layout(unit.context.struct).fields) do
			unit.layout[field.name] = field
		end
	end
	return unit.layout
end

-- the context is read through its methods, as the kernel's own objects are, so a name read or
-- assigned on it is refused, and a packet bound is named for what it is
function reads.GETFIELD(frame, pc, _, _, _, key)
	local packet = frame.unit.context.packet
	frame:check(pc, key ~= packet.base and key ~= packet.limit,
		"'%s' is a packet bound, not a number; '#' on the packet is its length", key)
	frame:refuse(pc, "the context has no field '%s'", key)
end
reads.SETFIELD = reads.GETFIELD

-- every field a context proxy exposes is an unsigned word, so the load needs no extension
local function loadfield(frame, state, dst, ctx, field)
	frame.code:load(insn.reg.R2, frame:fetch(ctx, insn.reg.R1), field.offset, field.size)
	frame:setreg(dst, insn.reg.R2)
	state[dst] = abstract.value{t = abstract.INT, name = field.name}
end

---
-- Lua register `A` := the context's length, the field its table names, of the context pointer in Lua
-- register `B`, as `#` on the context reads it.
-- @function luaebpf.emit.context.len
-- @tparam table frame the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @tparam table ins the `LEN`
-- @tparam table state the abstract state, a value per Lua register
-- @raise `<chunk>:<line>: the context has no length; '#' on the packet is its length`
function context.len(frame, pc, ins, state)
	local length = frame.unit.context.length
	frame:check(pc, length, "the context has no length; '#' on the packet is its length")
	loadfield(frame, state, ins.a, ins.b, context.layout(frame)[length])
end
reads.LEN = context.len

-- the value a setter is called with, held to its field as the kernel's own setter holds it: one
-- the compiler holds is refused at its line
local function storefield(frame, pc, ins, state, field)
	local value = state[ins.a + 2]
	frame:checktype(pc, value:isinteger(), field.name, "a number", value)
	local src = frame:getreg(pc, state, ins.a + 2, insn.reg.R2)
	local bits = field.size * frames.BYTE
	if value.k == nil then
		frame:fitsunsigned(pc, src, field.size, "out of bounds")
	else
		frame:check(pc, value.k >> bits == 0, "'%s' takes 0 to %d, not %d", field.name, (1 << bits) - 1, value.k)
	end
	frame.code:store(frame:fetch(ins.a + 1, insn.reg.R1), field.offset, src, field.size)
end

function context.kinds.read(frame, _, ins, state, _, row)
	loadfield(frame, state, ins.a, ins.a + 1, context.layout(frame)[row.member])
end

-- a setter answers the field it stored, read back
function context.kinds.readwrite(frame, pc, ins, state, name, row)
	if ins.b > VALUEARGS then
		storefield(frame, pc, ins, state, context.layout(frame)[row.member])
	end
	context.kinds.read(frame, pc, ins, state, name, row)
end

local function clear(frame, pc, ins, state, name, row)
	frame:check(pc, ins.b == VALUEARGS + 1 and state[ins.a + 2].t == abstract.NIL,
		"'%s' takes nil alone: writing it is not compiled yet", name)
	frame:move(frame:fetch(ins.a + 1, insn.reg.R1), insn.reg.R1)
	-- read at lowering: a program with no such call compiles over kernel scripts that lack the number
	frame.code:helper(proto.script("linux.bpf").func[row.clear])
	if ins.c > 1 then
		frame:answer(ins, state)
	end
end

-- a number the context may lack: 0 is a value of its field, so `present`, a field of its own, says
-- whether the context has it
function context.kinds.optional(frame, pc, ins, state, name, row)
	if ins.b > VALUEARGS then
		return clear(frame, pc, ins, state, name, row)
	end
	local code, fields, absent = frame.code, context.layout(frame), frame.code:label()
	local present, field = fields[row.present], fields[row.member]
	local ctx = frame:fetch(ins.a + 1, insn.reg.R1)
	code:load(insn.reg.R3, ctx, present.offset, present.size)
	code:set(insn.reg.R2, abstract.ABSENT)
	code:branchi(insn.jump.JEQ, insn.reg.R3, 0, absent)
	code:load(insn.reg.R2, ctx, field.offset, field.size)
	code:alui(insn.alu.AND, insn.reg.R2, row.mask)
	code:place(absent)
	frame:setreg(ins.a, insn.reg.R2)
	state[ins.a] = abstract.value{t = ANSWER, name = name}
end

function reads.method(frame, pc, ins, state, callee)
	local row = frame.unit.context.methods[callee.name]
	frame:check(pc, row, "the context has no method '%s'", callee.name)
	context.kinds[row.kind](frame, pc, ins, state, callee.name, row)
end

return context

