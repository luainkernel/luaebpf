--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The context proxy and the packet proxy read through it: a method of the context reads the field of
-- the context struct its program's constructor maps it to, at the offset the kernel's BTF lays that
-- field out at, a setter stores there first, and a number the context may lack is nil where the field
-- that says whether the context has it is 0; the packet's reads are those the kernel's data object
-- publishes, each held to the packet's bounds or copied out of the packet by the call the context
-- names, its length, the view of a struct a codec lays out over it, read a field at a time by the same
-- reads, and what a method called on either proxy or on a codec lowers to.
-- @module luaebpf.emit.packet

local insn     = require("luaebpf.insn")
local vmlinux  = require("bpf.vmlinux")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")

-- what each opcode that reads a value does, of the context, of the packet, of a view and of a struct
-- codec the body holds, declared in place below
local contextreads, packetreads, viewreads, codecreads = {}, {}, {}, {}

local ANSWER <const> = abstract.type("context answer", "word", "untested", "optional")
local BYTE   <const> = frames.BYTE
local CTX    <const> = abstract.type("context", "proxy", contextreads)
local INT    <const> = abstract.INT
local PACKET <const> = abstract.type("packet", "proxy", packetreads)
local VALUE  <const> = frames.VALUE
local VIEW   <const> = abstract.type("view", "proxy", viewreads)

-- MAX_PACKET_OFF: the verifier refuses arithmetic between a packet pointer and a register whose
-- range it does not know, and find_good_pkt_pointers leaves a pointer no range at all once the
-- offset's maximum plus the access would carry it past this. So a read between the bounds tests
-- its offset against the last one its width can start at. Anything above is out of bounds on
-- every XDP frame BPF_PROG_TEST_RUN or a NIC can build, and the interpreter raises there too.
local PACKETMAX <const> = 65535

-- what a read past the packet logs, as the kernel's data object raises it (luadata_checkbounds)
local BOUNDS <const> = "out of bounds"

-- the reads the kernel's own data object publishes (lib/luadata.c), and the load each becomes.
-- There is no getuint64: a Lua integer is 64-bit signed and has no unsigned twin.
local accessors = {
	getbyte   = {size = 1, signed = false},
	getuint8  = {size = 1, signed = false},
	getint8   = {size = 1, signed = true},
	getuint16 = {size = 2, signed = false},
	getint16  = {size = 2, signed = true},
	getuint32 = {size = 4, signed = false},
	getint32  = {size = 4, signed = true},
	getint64  = {size = 8, signed = true},
}

-- an accessor is called with the receiver and the offset, both of which OP_CALL counts
local ACCESSARGS <const> = 2

-- a view is made with the receiver, the packet and the offset, each of which OP_CALL counts
local VIEWARGS <const> = 3

-- a setter is called with the receiver and the value, both of which OP_CALL counts
local VALUEARGS <const> = 2

local packet = {CTX = CTX, PACKET = PACKET}

-- the kernel's own layout of the context struct, from its BTF, read once per program
local function layout(frame)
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
local function contextfield(frame, pc, key)
	local packet = frame.unit.context.packet
	frame:check(pc, key ~= packet.base and key ~= packet.limit,
		"'%s' is a packet bound, not a number; '#' on the packet is its length", key)
	frame:refuse(pc, "the context has no field '%s'", key)
end

function contextreads.GETFIELD(frame, pc, _, _, _, key)
	contextfield(frame, pc, key)
end
contextreads.SETFIELD = contextreads.GETFIELD

-- every field a context proxy exposes is an unsigned word, so the load needs no extension
local function contextload(frame, state, a, ctx, field)
	frame.code:load(insn.reg.R2, frame:fetch(ctx, insn.reg.R1), field.offset, field.size)
	frame:setreg(a, insn.reg.R2)
	state[a] = abstract.value{t = INT, name = field.name}
end

local function contextlen(frame, pc, ins, state)
	local length = frame.unit.context.length
	frame:check(pc, length, "the context has no length; '#' on the packet is its length")
	contextload(frame, state, ins.a, ins.b, layout(frame)[length])
end
contextreads.LEN = contextlen

-- the value a setter is called with, held to its field as the kernel's own setter holds it: one
-- the compiler holds is refused at its line
local function contextstore(frame, pc, ins, state, field)
	local value = state[ins.a + 2]
	frame:checktype(pc, abstract.isinteger(value), field.name, "a number", value)
	local src = frame:getreg(pc, state, ins.a + 2, insn.reg.R2)
	local bits = field.size * BYTE
	if value.k == nil then
		frame:fitsunsigned(pc, src, field.size, "out of bounds")
	else
		frame:check(pc, value.k >> bits == 0, "'%s' takes 0 to %d, not %d", field.name, (1 << bits) - 1, value.k)
	end
	frame.code:store(frame:fetch(ins.a + 1, insn.reg.R1), field.offset, src, field.size)
end

-- a number the context may lack: 0 is a value of its field, so `present`, a field of its own, says
-- whether the context has it
local function contextoptional(frame, ins, state, name, optional)
	local code, fields, absent = frame.code, layout(frame), frame.code:label()
	local present, field = fields[optional.present], fields[optional.member]
	local ctx = frame:fetch(ins.a + 1, insn.reg.R1)
	code:load(insn.reg.R3, ctx, present.offset, present.size)
	code:set(insn.reg.R2, abstract.ABSENT)
	code:branchi(insn.jump.JEQ, insn.reg.R3, 0, absent)
	code:load(insn.reg.R2, ctx, field.offset, field.size)
	code:alui(insn.alu.AND, insn.reg.R2, optional.mask)
	code:place(absent)
	frame:setreg(ins.a, insn.reg.R2)
	state[ins.a] = abstract.value{t = ANSWER, name = name}
end

-- a method reads the field its context maps it to, after storing there the value a setter is
-- called with, or the number the context may lack
local function contextcall(frame, pc, ins, state, name)
	local context = frame.unit.context
	local member = context.methods[name]
	frame:check(pc, member, "the context has no method '%s'", name)
	if type(member) == "table" then
		return contextoptional(frame, ins, state, name, member)
	end
	local field = layout(frame)[member]
	if context.writable[name] and ins.b > VALUEARGS then
		contextstore(frame, pc, ins, state, field)
	end
	contextload(frame, state, ins.a, ins.a + 1, field)
end

-- data and data_end, which the kernel rewrites a four-byte context load of into a full pointer
local function bounds(frame)
	local packet, fields = frame.unit.context.packet, layout(frame)
	return fields[packet.base], fields[packet.limit]
end

-- dst := the offset in Lua register at, plus a constant
local function offset(frame, at, plus, dst)
	frame:move(frame:fetch(at, dst), dst)
	if plus ~= 0 then
		frame.code:alui(insn.alu.ADD, dst, plus)
	end
end

-- One access, self-contained: data and data_end are re-read from the context rather than kept
-- live, so the proxy is one register that survives a call and cannot go stale.
local function directread(frame, pc, source, at, plus, access, what)
	local code, base, limit = frame.code, bounds(frame)
	frame:aligned(pc, what, access.size)
	offset(frame, at, plus, insn.reg.R4)
	local ptr, past = frame:fetch(source, insn.reg.R3), frame:stop(pc, BOUNDS)
	code:load(insn.reg.R1, ptr, base.offset, base.size)
	code:load(insn.reg.R2, ptr, limit.offset, limit.size)
	code:branchi(insn.jump.JGT, insn.reg.R4, PACKETMAX - access.size, past)
	code:alu(insn.alu.ADD, insn.reg.R1, insn.reg.R4)
	if frame.drop ~= "bounds" then
		code:alu(insn.alu.MOV, insn.reg.R4, insn.reg.R1)
		code:alui(insn.alu.ADD, insn.reg.R4, access.size)
		code:branch(insn.jump.JGT, insn.reg.R4, insn.reg.R2, past)
	end
	code:load(insn.reg.R1, insn.reg.R1, 0, access.size)
end

-- loadbytes, bpf_skb_load_bytes on TC, copies the bytes into the frame's value slot wherever the skb
-- holds them, and answers non-zero past the packet, where the interpreter raises. It takes the low
-- 32 bits of the offset, so the offset is tested against copymax first: one above it whose low 32
-- bits fall in the packet would read there.
local function copyread(frame, pc, source, at, plus, access, packet)
	local code, past = frame.code, frame:stop(pc, BOUNDS)
	offset(frame, at, plus, insn.reg.R2)
	frame:move(frame:fetch(source, insn.reg.R1), insn.reg.R1)
	code:branchi(insn.jump.JGT, insn.reg.R2, packet.copymax, past)
	code:alu(insn.alu.MOV, insn.reg.R3, insn.reg.FP)
	code:alui(insn.alu.ADD, insn.reg.R3, VALUE)
	code:set(insn.reg.R4, access.size)
	code:helper(packet.loadbytes)
	if frame.drop ~= "loadbytes" then
		code:branchi(insn.jump.JNE, insn.reg.R0, 0, past)
	end
	code:load(insn.reg.R1, insn.reg.FP, VALUE, access.size)
end

-- R1 := the access's bytes at the offset in Lua register at plus a constant, of the packet in Lua
-- register source, unextended
local function packetload(frame, pc, source, at, plus, access, what)
	local packet = frame.unit.context.packet
	if packet.loadbytes ~= nil then
		copyread(frame, pc, source, at, plus, access, packet)
	else
		directread(frame, pc, source, at, plus, access, what)
	end
end

local function packetread(frame, pc, ins, state, access, name)
	packetload(frame, pc, ins.a + 1, ins.a + 2, 0, access, string.format("'%s'", name))
	frame:decode(state, ins.a, access)
end

local function span(frame, ptr)
	local code, base, limit = frame.code, bounds(frame)
	code:load(insn.reg.R1, ptr, base.offset, base.size)
	code:load(insn.reg.R2, ptr, limit.offset, limit.size)
	code:alu(insn.alu.SUB, insn.reg.R2, insn.reg.R1)
	return insn.reg.R2
end

-- the length is what '#' on the kernel's data object answers and what the interpreted twin reads
-- off the same bytes: the distance between the bounds, or the skb's own where a read copies them
local function packetlen(frame, pc, ins, state)
	if frame.unit.context.packet.loadbytes ~= nil then
		return contextlen(frame, pc, ins, state)
	end
	frame:setreg(ins.a, span(frame, frame:fetch(ins.b, insn.reg.R3)))
	state[ins.a] = abstract.value{t = INT}
end
packetreads.LEN = packetlen

-- a method that takes a layer is called with the receiver and the layer, both of which OP_CALL counts
local LAYERARGS <const> = 2

-- the packet proxy is the context register under another type: one register, passed to a
-- subprogram in one argument, with nothing to keep live across a call
local function contextpacket(frame, pc, ins, state, name)
	local packet = frame.unit.context.packet
	frame:check(pc, not packet.layered or ins.b <= LAYERARGS, "'%s' with a layer is not compiled yet", name)
	local ctx = frame:fetch(ins.a + 1, insn.reg.R3)
	frame:setreg(ins.a, ctx)
	state[ins.a] = abstract.value{t = PACKET, name = name}
end

function contextreads.method(frame, pc, ins, state, callee)
	if callee.name == frame.unit.context.packet.method then
		return contextpacket(frame, pc, ins, state, callee.name)
	end
	contextcall(frame, pc, ins, state, callee.name)
end

-- whether a value the body holds is a struct codec, whose view a compiled function makes
local function iscodec(value)
	local codec = value.k
	return type(codec) == "table" and codec.layout ~= nil and codec.view ~= nil
end
abstract.kind(abstract.OTHER, iscodec, codecreads)

-- a view of the struct a codec lays out, from an offset into the packet: its register holds the
-- offset, and its state the codec, whose layout a field is read at
function codecreads.method(frame, pc, ins, state, callee)
	frame:check(pc, callee.name == "view", "a codec's '%s' cannot be called in a compiled function", callee.name)
	frame:check(pc, ins.b - 1 >= VIEWARGS, "'view' takes the packet and an offset")
	local data, at = state[ins.a + 2], state[ins.a + 3]
	frame:checktype(pc, data ~= nil and data.t == PACKET, "view", "the packet", data)
	frame:checktype(pc, abstract.isinteger(at), "view", "an offset", at)
	frame:setreg(ins.a, frame:fetch(ins.a + 3, insn.reg.R1))
	state[ins.a] = abstract.value{t = VIEW, codec = callee.recv.k}
end

---
-- Refuses the call of a method its receiver does not have, the `method` handler of a receiver's type
-- that declares none, as it is called.
-- @function luaebpf.emit.packet.nomethod
-- @tparam table frame the frame of the function being lowered
-- @tparam integer pc the instruction, whose line a refusal names
-- @param ins the `CALL`
-- @param state the abstract state
-- @tparam table callee the method, which carries its receiver as `recv`
-- @raise `<chunk>:<line>: the <type> has no method '<name>'`
function packet.nomethod(frame, pc, _, _, callee)
	frame:refuse(pc, "the %s has no method '%s'", callee.recv:typename(), callee.name)
end

-- a read the kernel's data object publishes, called on the packet
function packetreads.method(frame, pc, ins, state, callee)
	local access = accessors[callee.name]
	if access == nil then
		return packet.nomethod(frame, pc, ins, state, callee)
	end
	-- getreg takes any word, so an unchecked offset reads where the interpreter would raise
	frame:check(pc, ins.b - 1 >= ACCESSARGS, "'%s' takes an offset", callee.name)
	local at = state[ins.a + 2]
	frame:checktype(pc, abstract.isinteger(at), callee.name, "a number", at)
	packetread(frame, pc, ins, state, access, callee.name)
end

-- the field or the bitfield a codec's layout names key, or nil
local function fieldof(codec, key)
	for _, field in ipairs(codec.layout.fields) do
		if field.name == key then
			return field
		end
	end
	for _, field in ipairs(codec.layout.bitfields or {}) do
		if field.name == key then
			return field
		end
	end
end

-- the parameter holding the context or a packet, each the context pointer, which a view, holding its
-- offset alone, is read through: a register past the parameters may be one a single path wrote
local function holder(frame, pc, state)
	for i = 0, frame.proto.numparams - 1 do
		local value = state[i]
		if value.t == CTX or value.t == PACKET then
			return i
		end
	end
	frame:refuse(pc, "a view is read through the context or a packet, which no parameter of the function holds here")
end

-- a field of a view: one packet read, at the view's offset plus the field's, of the field's width or
-- of the load that covers a bitfield, then read as the codec reads it
local function viewfield(frame, pc, ins, state, value, key)
	frame:check(pc, value.codec, "a view here is of more than one struct")
	local field = fieldof(value.codec, key)
	frame:check(pc, field, "a view has no field '%s'", key)
	frame:check(pc, insn.loadable(field.size), "a view reads 1, 2, 4 or 8 bytes at a time, not %d", field.size)
	packetload(frame, pc, holder(frame, pc, state), ins.b, field.offset, field, string.format("field '%s'", key))
	frame:decode(state, ins.a, field, key)
end
viewreads.GETFIELD = viewfield

return packet

