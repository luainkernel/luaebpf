--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The comparisons, TEST, TESTSET and JMP: a test whose outcome the types decide is the jump or
-- nothing, and any other a conditional jump.
-- @module luaebpf.emit.branch

local insn    = require("luaebpf.insn")
local shared  = require("luaebpf.emit.frame")
local loads   = require("luaebpf.emit.loads")
local map     = require("luaebpf.emit.map")
local runtime = require("luaebpf.emit.runtime")

local BOOL  <const> = shared.BOOL
local INT   <const> = shared.INT
local MAYBE <const> = map.MAYBE
local NIL   <const> = shared.NIL
local OTHER <const> = shared.OTHER

local branch = {}

local relations = {
	EQ = {[true] = insn.jump.JEQ, [false] = insn.jump.JNE},
	LT = {[true] = insn.jump.JSLT, [false] = insn.jump.JSGE},
	LE = {[true] = insn.jump.JSLE, [false] = insn.jump.JSGT},
	GT = {[true] = insn.jump.JSGT, [false] = insn.jump.JSLE},
	GE = {[true] = insn.jump.JSGE, [false] = insn.jump.JSLT},
}

-- a test whose outcome the types already decide is the jump, or nothing at all
local function settled(frame, pc, state, taken)
	if not taken then
		frame:reach(pc + 2, state)
		return false
	end
	local target = frame:jumptarget(pc + 1)
	frame.code:jump(frame:labelof(target))
	frame:reach(target, state)
	return false
end

local function testjump(frame, pc, state, op, dst, src)
	local target = frame:jumptarget(pc + 1)
	frame.code:branch(op, dst, src, frame:labelof(target))
	frame:reach(target, state)
	frame:reach(pc + 2, state)
	return false
end

local function ordered(frame, pc, relation, a, b)
	if relation == "EQ" then
		return
	end
	if not shared.isinteger(a) or not shared.isinteger(b) then
		frame:refuse(pc, "attempt to compare a %s with a %s", shared.typename(a), shared.typename(b))
	end
end

-- whether the compiler holds the value itself, rather than the register
local function held(value)
	return value ~= nil and (value.k ~= nil or value.t == NIL)
end

-- the type mask of a bytecode constant
local function typeof(value)
	local kind = type(value)
	if kind == "number" then
		return INT
	end
	if kind == "boolean" then
		return BOOL
	end
	if value == nil then
		return NIL
	end
	return OTHER
end

local function undecidable(frame, pc, a, b)
	frame:refuse(pc, "a %s cannot be compared with a %s here", shared.typename(a), shared.typename(b))
end

local function ismethod(value)
	return value ~= nil and (value.t & shared.classes.method) ~= 0
end

-- what '==' reads: two values the program tested, and no method, since x[name] after the MOVE of x is
-- read as x:name, where Lua's x[name] may be a field or nil
local function operands(frame, pc, a, b)
	frame:tested(pc, a)
	frame:tested(pc, b)
	if ismethod(a) or ismethod(b) then
		undecidable(frame, pc, a, b)
	end
end

-- the answer Lua's '==' is pinned to, and nil where the registers carry it
local function equality(frame, pc, a, b)
	operands(frame, pc, a, b)
	if shared.exact(a) and shared.exact(b) then
		if a.t ~= b.t then
			return false -- Lua's '==' is false across types
		end
		if a.t == INT or a.t == BOOL then
			return nil
		end
	end
	if held(a) and held(b) then
		return a.k == b.k
	end
	undecidable(frame, pc, a, b)
end

local function compare(frame, pc, ins, state, relation, b)
	local a = state[ins.a]
	ordered(frame, pc, relation, a, b)
	if relation == "EQ" then
		local answer = equality(frame, pc, a, b)
		if answer ~= nil then
			return settled(frame, pc, state, answer == ins.k)
		end
	end
	frame:into(pc, state, ins.a, insn.reg.R1)
	return testjump(frame, pc, state, relations[relation][ins.k], insn.reg.R1,
		frame:getreg(pc, state, ins.b, insn.reg.R2))
end

function branch.EQ(frame, pc, ins, state) return compare(frame, pc, ins, state, "EQ", state[ins.b]) end
function branch.LT(frame, pc, ins, state) return compare(frame, pc, ins, state, "LT", state[ins.b]) end
function branch.LE(frame, pc, ins, state) return compare(frame, pc, ins, state, "LE", state[ins.b]) end

local function compareconst(frame, pc, ins, state, relation, value)
	local a, b = state[ins.a], {t = typeof(value), k = value}
	if relation == "EQ" and b.t == NIL and runtime.answers(a) then
		return runtime.test(frame, pc, ins, state, not ins.k)
	end
	ordered(frame, pc, relation, a, b)
	if relation == "EQ" then
		local answer = equality(frame, pc, a, b)
		if answer ~= nil then
			return settled(frame, pc, state, answer == ins.k)
		end
	end
	local operand = value
	if b.t == BOOL then -- the register carries the 1 or 0 'resolve' stored for it
		operand = value and 1 or 0
	end
	frame:into(pc, state, ins.a, insn.reg.R1)
	frame.code:set(insn.reg.R2, operand)
	return testjump(frame, pc, state, relations[relation][ins.k], insn.reg.R1, insn.reg.R2)
end

function branch.EQI(frame, pc, ins, state) return compareconst(frame, pc, ins, state, "EQ", ins.sb) end
function branch.LTI(frame, pc, ins, state) return compareconst(frame, pc, ins, state, "LT", ins.sb) end
function branch.LEI(frame, pc, ins, state) return compareconst(frame, pc, ins, state, "LE", ins.sb) end
function branch.GTI(frame, pc, ins, state) return compareconst(frame, pc, ins, state, "GT", ins.sb) end
function branch.GEI(frame, pc, ins, state) return compareconst(frame, pc, ins, state, "GE", ins.sb) end

function branch.EQK(frame, pc, ins, state)
	return compareconst(frame, pc, ins, state, "EQ", frame:constant(pc, ins.b))
end

function branch.TEST(frame, pc, ins, state)
	local value = state[ins.a]
	-- a register nil on one path holds 0 there, the word a lookup that found nothing leaves
	if value ~= nil and value.t | NIL == MAYBE | NIL then
		return map.testlookup(frame, pc, ins, state)
	end
	if runtime.answers(value) then
		return runtime.test(frame, pc, ins, state, ins.k)
	end
	local known = frame:truth(pc, state, ins.a)
	if known ~= nil then
		return settled(frame, pc, state, known == ins.k)
	end
	frame:into(pc, state, ins.a, insn.reg.R1)
	frame.code:set(insn.reg.R2, 0)
	return testjump(frame, pc, state, relations.EQ[not ins.k], insn.reg.R1, insn.reg.R2)
end

function branch.TESTSET(frame, pc, ins, state)
	local known = frame:truth(pc, state, ins.b)
	if known ~= nil then
		if known ~= ins.k then
			frame:reach(pc + 2, state)
			return false
		end
		loads.moveslot(frame, state, ins.a, ins.b)
		local target = frame:jumptarget(pc + 1)
		frame.code:jump(frame:labelof(target))
		frame:reach(target, state)
		return false
	end
	local skip = frame.code:label()
	frame:into(pc, state, ins.b, insn.reg.R1)
	frame.code:branchi(ins.k and insn.jump.JEQ or insn.jump.JNE, insn.reg.R1, 0, skip)
	local taken = shared.copy(state)
	frame:setreg(ins.a, insn.reg.R1)
	taken[ins.a] = state[ins.b]
	local target = frame:jumptarget(pc + 1)
	frame.code:jump(frame:labelof(target))
	frame.code:place(skip)
	frame:reach(target, taken)
	frame:reach(pc + 2, state)
	return false
end

function branch.JMP(frame, pc, _, state)
	local target = frame:jumptarget(pc)
	frame.code:jump(frame:labelof(target))
	frame:reach(target, state)
	return false
end

return branch

