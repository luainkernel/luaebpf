--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The numeric for: its iterations counted up front, as lvm.c's forprep counts them, and a loop the
-- compiler cannot bound counted by the kernel's iterator, with may_goto in its body where the kernel
-- has it.
-- @module luaebpf.emit.forloop

local insn     = require("luaebpf.insn")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")

local INT <const> = abstract.INT

local MININT <const> = 1 << 63

local INTSIZE <const> = 4 -- bpf_iter_num_new answers an int, and bpf_iter_num_next points at one

-- what a stop of the kernel's counting logs, where Lua makes every pass and raises nothing
local BUDGET <const> = "'for' outruns the budget the kernel gives it"

local ZEROSTEP <const> = "'for' step is zero"

local forloop = {}

-- a bound the compiler proved: the three control registers carry a value it knows, so the count
-- is a constant and the verifier can walk the loop instead of being handed an iteration budget
local function bounded(state, a)
	for i = a, a + 2 do
		local value = state[i]
		if value == nil or value.t ~= INT or value.k == nil then
			return false
		end
	end
	return true
end

local function ult(a, b)
	return (a ~ MININT) < (b ~ MININT)
end

-- the iteration count is unsigned, and Lua's '//' is not; halving first keeps the dividend
-- positive, and one correction step recovers the bit that shifted out
local function udiv(a, b)
	if b < 0 then
		return ult(a, b) and 0 or 1
	end
	if a >= 0 then
		return a // b
	end
	local q = ((a >> 1) // b) << 1
	if not ult(a - q * b, b) then
		q = q + 1
	end
	return q
end

local function counted(frame, pc, ins, state, a)
	local init, limit, step = state[a].k, state[a + 1].k, state[a + 2].k
	if (step > 0 and init > limit) or (step < 0 and init < limit) then
		frame:jumpto(pc + ins.bx + 2, state)
		return true
	end
	if step > 0 then
		frame:setimm(a, udiv(limit - init, step))
	else
		frame:setimm(a, udiv(init - limit, -step))
	end
	frame:setimm(a + 1, step)
	frame:setimm(a + 2, init)
	return false
end

-- as lvm.c's forprep does, the iterations are counted up front, so the loop cannot run past its
-- limit by overflowing it
local function counting(frame, pc, ins, state, a)
	local code = frame.code
	local skip = frame:labelof(pc + ins.bx + 2)
	local descending, divide, store = code:label(), code:label(), code:label()
	frame:into(pc, state, a, insn.reg.R1)
	frame:into(pc, state, a + 1, insn.reg.R2)
	frame:into(pc, state, a + 2, insn.reg.R3)
	if state[a + 2].k == nil then
		code:branchi(insn.jump.JEQ, insn.reg.R3, 0, frame:stop(pc, ZEROSTEP))
	end
	code:alu(insn.alu.MOV, insn.reg.R5, insn.reg.R3)
	code:branchi(insn.jump.JSLT, insn.reg.R3, 0, descending)
	code:branch(insn.jump.JSGT, insn.reg.R1, insn.reg.R2, skip)
	code:alu(insn.alu.SUB, insn.reg.R2, insn.reg.R1)
	code:jump(divide)
	code:place(descending)
	code:branch(insn.jump.JSLT, insn.reg.R1, insn.reg.R2, skip)
	code:alu(insn.alu.MOV, insn.reg.R4, insn.reg.R1)
	code:alu(insn.alu.SUB, insn.reg.R4, insn.reg.R2)
	code:alu(insn.alu.MOV, insn.reg.R2, insn.reg.R4)
	code:neg(insn.reg.R3)
	code:place(divide)
	code:branchi(insn.jump.JEQ, insn.reg.R3, 1, store)
	code:alu(insn.alu.DIV, insn.reg.R2, insn.reg.R3)
	code:place(store)
	frame:setreg(a, insn.reg.R1)
	frame:setreg(a + 1, insn.reg.R5)
	frame:setreg(a + 2, insn.reg.R1)
end

-- the kernel's iterator counts the passes after the first, numbered from 1: the end it takes is an
-- int, so a count no int holds stops the program, and it answers an error past the passes it counts,
-- where the program stops too
local function iterated(frame, pc, ins, state, a)
	local code = frame.code
	counting(frame, pc, ins, state, a)
	code:branchi(insn.jump.JGE, insn.reg.R2, frame.unit.intmax, frame:stop(pc, BUDGET))
	local loop = frame:enter(pc, pc + ins.bx + 1)
	code:alu(insn.alu.MOV, insn.reg.R3, insn.reg.R2)
	code:alui(insn.alu.ADD, insn.reg.R3, 1)
	code:set(insn.reg.R2, 1)
	frame:iterate(frames.iterator.new, loop)
	frame:extend(insn.reg.R0, INTSIZE)
	code:branchi(insn.jump.JNE, insn.reg.R0, 0, frame:stop(pc, BUDGET))
end

-- the three registers of a numeric 'for', each of which a path may have left unset, are numbers
local function numeric(frame, pc, state, first)
	for i = first, first + 2 do
		local value = state[i]
		frame:checktype(pc, abstract.isinteger(value), "for", "numbers", value)
	end
end

function forloop.FORPREP(frame, pc, ins, state)
	local a = ins.a
	numeric(frame, pc, state, a)
	frame:check(pc, state[a + 2].k ~= 0, ZEROSTEP)
	local proven = bounded(state, a)
	frame.bounded[pc + ins.bx + 1] = proven
	local step = state[a + 2].k
	local never = proven and counted(frame, pc, ins, state, a)
	if not never then
		if not proven then
			iterated(frame, pc, ins, state, a)
		end
		state[a] = abstract.value{t = INT}
		state[a + 1] = abstract.value{t = INT, k = step}
		state[a + 2] = abstract.value{t = INT}
		frame:reach(pc + ins.bx + 2, state)
		frame:reach(pc + 1, state)
	end
	return false
end

-- a loop the compiler bounds counts its passes down in its first register, and adds the step to i, as
-- OP_FORLOOP does
local function countdown(frame, pc, ins, state)
	local a, code = ins.a, frame.code
	frame:into(pc, state, a, insn.reg.R1)
	code:branchi(insn.jump.JEQ, insn.reg.R1, 0, frame:labelof(pc + 1))
	code:alui(insn.alu.ADD, insn.reg.R1, -1)
	frame:setreg(a, insn.reg.R1)
	frame:into(pc, state, a + 2, insn.reg.R2)
	code:alu(insn.alu.ADD, insn.reg.R2, frame:getreg(pc, state, a + 1, insn.reg.R3))
	frame:setreg(a + 2, insn.reg.R2)
	code:jump(frame:labelof(pc + 1 - ins.bx))
end

-- the iterator counts the passes of any other, and answers NULL past the last, where it is destroyed
-- and the code after the loop follows. i is the start in the first register plus the step times the
-- pass the iterator answers: an i each pass carries to the next, once the body has made it precise,
-- differs from every pass the verifier walked, which then walks them all
local function iterating(frame, pc, ins, state, loop)
	local a, code, done = ins.a, frame.code, frame.code:label()
	frame:iterate(frames.iterator.next, loop)
	code:branchi(insn.jump.JEQ, insn.reg.R0, 0, done)
	if frame.unit.maygoto then
		code:maygoto(frame:stop(pc, BUDGET)) -- the time the kernel gives a call's loops, where it times them
	end
	code:load(insn.reg.R1, insn.reg.R0, 0, INTSIZE)
	code:alu(insn.alu.MUL, insn.reg.R1, frame:getreg(pc, state, a + 1, insn.reg.R2))
	code:alu(insn.alu.ADD, insn.reg.R1, frame:getreg(pc, state, a, insn.reg.R2))
	frame:setreg(a + 2, insn.reg.R1)
	code:jump(frame:labelof(pc + 1 - ins.bx))
	code:place(done)
	frame:iterate(frames.iterator.destroy, loop)
end

function forloop.FORLOOP(frame, pc, ins, state)
	local a = ins.a
	if frame.bounded[pc] then
		countdown(frame, pc, ins, state)
	else
		iterating(frame, pc, ins, state, frame.loops[#frame.loops])
	end
	state[a] = abstract.value{t = INT}
	state[a + 2] = abstract.value{t = INT}
	frame:reach(pc + 1 - ins.bx, state)
	frame:reach(pc + 1, state)
	return false
end

return forloop

