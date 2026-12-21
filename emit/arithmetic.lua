--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The arithmetic opcodes, with Lua's semantics over 64-bit integers: floor division and modulo, the
-- shifts, the unary operators and NOT.
-- @module luaebpf.emit.arithmetic

local insn   = require("luaebpf.insn")
local shared = require("luaebpf.emit.frame")

local BOOL  <const> = shared.BOOL
local INT   <const> = shared.INT
local NBITS <const> = shared.NBITS

local arithmetic = {}

-- negated, math.mininteger is itself, which BPF_DIV and BPF_MOD read as 2^63, its magnitude
local function negate(code, r, sign)
	local skip = code:label()
	code:branchi(insn.jump.JSGE, sign, 0, skip)
	code:neg(r)
	code:place(skip)
end

-- Lua's floor division over the magnitudes, since the s390 JIT of v6.6 and others of the range read
-- BPF_SDIV as BPF_DIV: the quotient is corrected toward minus infinity when the operands' signs
-- differ, and a divisor of zero raises, so the program stops
local function floordiv(frame, pc)
	local code = frame.code
	local done = code:label()
	if frame.drop ~= "divisor" then
		code:branchi(insn.jump.JEQ, insn.reg.R2, 0, frame:stop(pc, "attempt to divide by zero"))
	end
	code:alu(insn.alu.MOV, insn.reg.R3, insn.reg.R1)
	code:alu(insn.alu.XOR, insn.reg.R3, insn.reg.R2)
	negate(code, insn.reg.R1, insn.reg.R1)
	negate(code, insn.reg.R2, insn.reg.R2)
	code:alu(insn.alu.MOV, insn.reg.R4, insn.reg.R1)
	code:alu(insn.alu.MOD, insn.reg.R4, insn.reg.R2)
	code:alu(insn.alu.DIV, insn.reg.R1, insn.reg.R2)
	code:branchi(insn.jump.JSGE, insn.reg.R3, 0, done)
	code:neg(insn.reg.R1)
	code:branchi(insn.jump.JEQ, insn.reg.R4, 0, done)
	code:alui(insn.alu.ADD, insn.reg.R1, -1)
	code:place(done)
end

-- Lua's modulo over the magnitudes, as floordiv divides them: the remainder takes the divisor's sign
local function floormod(frame, pc)
	local code = frame.code
	local done = code:label()
	if frame.drop ~= "divisor" then
		code:branchi(insn.jump.JEQ, insn.reg.R2, 0, frame:stop(pc, "attempt to perform 'n%%0'"))
	end
	code:alu(insn.alu.MOV, insn.reg.R3, insn.reg.R1)
	code:alu(insn.alu.MOV, insn.reg.R4, insn.reg.R2)
	negate(code, insn.reg.R1, insn.reg.R1)
	negate(code, insn.reg.R4, insn.reg.R4)
	code:alu(insn.alu.MOD, insn.reg.R1, insn.reg.R4)
	negate(code, insn.reg.R1, insn.reg.R3)
	code:branchi(insn.jump.JEQ, insn.reg.R1, 0, done)
	code:alu(insn.alu.XOR, insn.reg.R3, insn.reg.R2) -- r3 is the dividend, whose sign the remainder takes
	code:branchi(insn.jump.JSGE, insn.reg.R3, 0, done)
	code:alu(insn.alu.ADD, insn.reg.R1, insn.reg.R2)
	code:place(done)
end

-- luaV_shiftl: logical in both directions, zero past the word, and a negative count shifts the
-- other way; eBPF masks the count to 63, so the range is tested rather than trusted
local function shiftl(frame)
	local code = frame.code
	local right, zero, done = code:label(), code:label(), code:label()
	code:branchi(insn.jump.JSLT, insn.reg.R2, 0, right)
	code:branchi(insn.jump.JSGE, insn.reg.R2, NBITS, zero)
	code:alu(insn.alu.LSH, insn.reg.R1, insn.reg.R2)
	code:jump(done)
	code:place(right)
	code:branchi(insn.jump.JSLE, insn.reg.R2, -NBITS, zero)
	code:neg(insn.reg.R2)
	code:alu(insn.alu.RSH, insn.reg.R1, insn.reg.R2)
	code:jump(done)
	code:place(zero)
	code:set(insn.reg.R1, 0)
	code:place(done)
end

-- every binary operator over R1 and R2, leaving the result in R1
local binops = {}

function binops.ADD(frame) frame.code:alu(insn.alu.ADD, insn.reg.R1, insn.reg.R2) end
function binops.SUB(frame) frame.code:alu(insn.alu.SUB, insn.reg.R1, insn.reg.R2) end
function binops.MUL(frame) frame.code:alu(insn.alu.MUL, insn.reg.R1, insn.reg.R2) end
function binops.BAND(frame) frame.code:alu(insn.alu.AND, insn.reg.R1, insn.reg.R2) end
function binops.BOR(frame) frame.code:alu(insn.alu.OR, insn.reg.R1, insn.reg.R2) end
function binops.BXOR(frame) frame.code:alu(insn.alu.XOR, insn.reg.R1, insn.reg.R2) end
function binops.IDIV(frame, pc) floordiv(frame, pc) end
function binops.MOD(frame, pc) floormod(frame, pc) end
function binops.SHL(frame) shiftl(frame) end

function binops.SHR(frame)
	frame.code:neg(insn.reg.R2)
	shiftl(frame)
end

-- the kernel calls no metamethod, so every operand an arithmetic opcode reads is a number; Lua's
-- message calls one type a value, and a join reads as what else it may be
local function numbers(frame, pc, ...)
	for _, value in ipairs({...}) do
		if not shared.isinteger(value) then
			local name = shared.typename(value)
			frame:refuse(pc, "attempt to perform arithmetic on a %s",
				shared.exact(value) and name .. " value" or name)
		end
	end
end

-- R[A] := R[B] op R[C], and R[A] := R[B] op <constant>; a constant takes a register too, since
-- eBPF's immediate is 32 bits and Lua's constants are not
local function register(frame, pc, ins, state, op)
	frame:into(pc, state, ins.b, insn.reg.R1)
	frame:into(pc, state, ins.c, insn.reg.R2)
	numbers(frame, pc, state[ins.b], state[ins.c])
	binops[op](frame, pc)
	frame:setreg(ins.a, insn.reg.R1)
	state[ins.a] = {t = INT}
end

local function immediate(frame, pc, ins, state, op, value)
	frame:into(pc, state, ins.b, insn.reg.R1)
	numbers(frame, pc, state[ins.b])
	frame.code:set(insn.reg.R2, value)
	binops[op](frame, pc)
	frame:setreg(ins.a, insn.reg.R1)
	state[ins.a] = {t = INT}
end

local function numeric(frame, pc, value)
	if type(value) ~= "number" then
		frame:refuse(pc, "attempt to perform arithmetic on a %s constant", type(value))
	end
	return value
end

function arithmetic.ADD(frame, pc, ins, state) register(frame, pc, ins, state, "ADD") end
function arithmetic.SUB(frame, pc, ins, state) register(frame, pc, ins, state, "SUB") end
function arithmetic.MUL(frame, pc, ins, state) register(frame, pc, ins, state, "MUL") end
function arithmetic.MOD(frame, pc, ins, state) register(frame, pc, ins, state, "MOD") end
function arithmetic.IDIV(frame, pc, ins, state) register(frame, pc, ins, state, "IDIV") end
function arithmetic.BAND(frame, pc, ins, state) register(frame, pc, ins, state, "BAND") end
function arithmetic.BOR(frame, pc, ins, state) register(frame, pc, ins, state, "BOR") end
function arithmetic.BXOR(frame, pc, ins, state) register(frame, pc, ins, state, "BXOR") end
function arithmetic.SHL(frame, pc, ins, state) register(frame, pc, ins, state, "SHL") end
function arithmetic.SHR(frame, pc, ins, state) register(frame, pc, ins, state, "SHR") end

function arithmetic.ADDK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "ADD", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.SUBK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "SUB", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.MULK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "MUL", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.MODK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "MOD", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.IDIVK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "IDIV", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.BANDK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "BAND", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.BORK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "BOR", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.BXORK(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "BXOR", numeric(frame, pc, frame:constant(pc, ins.c)))
end

function arithmetic.ADDI(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "ADD", ins.sc)
end

-- the constant is the left operand of a SHLI, and a SHRI's count is negated into a shift left
function arithmetic.SHLI(frame, pc, ins, state)
	frame:into(pc, state, ins.b, insn.reg.R2)
	numbers(frame, pc, state[ins.b])
	frame.code:set(insn.reg.R1, ins.sc)
	shiftl(frame)
	frame:setreg(ins.a, insn.reg.R1)
	state[ins.a] = {t = INT}
end

function arithmetic.SHRI(frame, pc, ins, state)
	immediate(frame, pc, ins, state, "SHL", -ins.sc)
end

function arithmetic.UNM(frame, pc, ins, state)
	frame:into(pc, state, ins.b, insn.reg.R2)
	numbers(frame, pc, state[ins.b])
	frame.code:set(insn.reg.R1, 0)
	frame.code:alu(insn.alu.SUB, insn.reg.R1, insn.reg.R2)
	frame:setreg(ins.a, insn.reg.R1)
	state[ins.a] = {t = INT}
end

function arithmetic.BNOT(frame, pc, ins, state)
	frame:into(pc, state, ins.b, insn.reg.R1)
	numbers(frame, pc, state[ins.b])
	frame.code:alui(insn.alu.XOR, insn.reg.R1, -1)
	frame:setreg(ins.a, insn.reg.R1)
	state[ins.a] = {t = INT}
end

function arithmetic.NOT(frame, pc, ins, state)
	local known = frame:truth(pc, state, ins.b)
	if known ~= nil then
		frame:resolve(pc, state, ins.a, not known)
		return
	end
	local one, done = frame.code:label(), frame.code:label()
	frame:into(pc, state, ins.b, insn.reg.R1)
	frame.code:branchi(insn.jump.JEQ, insn.reg.R1, 0, one)
	frame.code:set(insn.reg.R2, 0)
	frame.code:jump(done)
	frame.code:place(one)
	frame.code:set(insn.reg.R2, 1)
	frame.code:place(done)
	frame:setreg(ins.a, insn.reg.R2)
	state[ins.a] = {t = BOOL}
end

-- the metamethod opcode, which the VM skips when both operands were numbers; 'numbers' reads
-- them where they are still live, since the opcode before this one writes over one of them
local function skipped() end

arithmetic.MMBIN, arithmetic.MMBINI, arithmetic.MMBINK = skipped, skipped, skipped

return arithmetic

