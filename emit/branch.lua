--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The comparisons, TEST, TESTSET and JMP: a test whose outcome the types decide is the jump or
-- nothing, and any other a conditional jump.
-- @module luaebpf.emit.branch

local insn     = require("luaebpf.insn")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")
local loads    = require("luaebpf.emit.loads")
local map      = require("luaebpf.emit.map")

local BOOL  <const> = abstract.BOOL
local INT   <const> = abstract.INT
local MAYBE <const> = map.MAYBE
local NIL   <const> = abstract.NIL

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
	frame:jumpto(frame:jumptarget(pc + 1), state)
	return false
end

local function testjump(frame, pc, state, op, dst, src)
	local target = frame:jumptarget(pc + 1)
	frame.code:branch(op, dst, src, frame:labelof(target))
	frame:reach(target, state)
	frame:reach(pc + 2, state)
	return false
end

local function decidable(frame, pc, cond, left, right)
	frame:check(pc, cond, "a %s cannot be compared with a %s here", abstract.typename(left), abstract.typename(right))
end

local function ismethod(value)
	return value ~= nil and (value.t & abstract.classes.method) ~= 0
end

-- what '==' reads: two values the program tested, and no method, since x[name] after the MOVE of x is
-- read as x:name, where Lua's x[name] may be a field or nil
local function operands(frame, pc, a, b)
	frame:tested(pc, a)
	frame:tested(pc, b)
	decidable(frame, pc, not ismethod(a) and not ismethod(b), a, b)
end

-- the answer Lua's '==' is pinned to, and nil where the registers carry it
local function equality(frame, pc, a, b)
	operands(frame, pc, a, b)
	local defined = a ~= nil and b ~= nil
	if defined and a:exact() and b:exact() then
		if a.t ~= b.t then
			return false -- Lua's '==' is false across types
		end
		if a.t == INT or a.t == BOOL then
			return nil
		end
	end
	decidable(frame, pc, defined and a:held() and b:held(), a, b)
	return a.k == b.k
end

-- the answer the types pin a comparison to, nil where the registers carry it: an order compares
-- numbers alone, and '==' any two values
local function decided(frame, pc, relation, left, right)
	if relation == "EQ" then
		return equality(frame, pc, left, right)
	end
	frame:check(pc, abstract.isinteger(left) and abstract.isinteger(right), "attempt to compare a %s with a %s",
		abstract.typename(left), abstract.typename(right))
end

local function compare(frame, pc, ins, state, relation, b)
	local a = state[ins.a]
	local answer = decided(frame, pc, relation, a, b)
	if answer ~= nil then
		return settled(frame, pc, state, answer == ins.k)
	end
	frame:into(pc, state, ins.a, insn.reg.R1)
	return testjump(frame, pc, state, relations[relation][ins.k], insn.reg.R1,
		frame:getreg(pc, state, ins.b, insn.reg.R2))
end

-- a comparison of two registers, the opcode named for its relation
for _, relation in ipairs({"EQ", "LT", "LE"}) do
	branch[relation] = function(frame, pc, ins, state)
		return compare(frame, pc, ins, state, relation, state[ins.b])
	end
end

local function compareconst(frame, pc, ins, state, relation, value)
	local a, b = state[ins.a], abstract.value{t = abstract.typeof(value), k = value}
	if relation == "EQ" and b.t == NIL and abstract.isoptional(a) then
		return frame:testoptional(pc, ins, state, not ins.k)
	end
	local answer = decided(frame, pc, relation, a, b)
	if answer ~= nil then
		return settled(frame, pc, state, answer == ins.k)
	end
	frame:into(pc, state, ins.a, insn.reg.R1)
	frame.code:set(insn.reg.R2, abstract.word(value)) -- the word 'resolve' stores for it
	return testjump(frame, pc, state, relations[relation][ins.k], insn.reg.R1, insn.reg.R2)
end

-- a comparison of a register with the immediate sB, the opcode named for its relation and I
for relation in pairs(relations) do
	branch[relation .. "I"] = function(frame, pc, ins, state)
		return compareconst(frame, pc, ins, state, relation, ins.sb)
	end
end

function branch.EQK(frame, pc, ins, state)
	return compareconst(frame, pc, ins, state, "EQ", frame:constant(pc, ins.b))
end

function branch.TEST(frame, pc, ins, state)
	local value = state[ins.a]
	-- a register nil on one path holds 0 there, the word a lookup that found nothing leaves
	if value ~= nil and value.t | NIL == MAYBE | NIL then
		return map.testlookup(frame, pc, ins, state)
	end
	if abstract.isoptional(value) then
		return frame:testoptional(pc, ins, state, ins.k)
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
		if known == ins.k then
			loads.moveslot(frame, state, ins.a, ins.b)
		end
		return settled(frame, pc, state, known == ins.k)
	end
	local skip = frame.code:label()
	frame:into(pc, state, ins.b, insn.reg.R1)
	frame.code:branchi(ins.k and insn.jump.JEQ or insn.jump.JNE, insn.reg.R1, 0, skip)
	local taken = frames.copy(state)
	frame:setreg(ins.a, insn.reg.R1)
	taken[ins.a] = state[ins.b]
	frame:jumpto(frame:jumptarget(pc + 1), taken)
	frame.code:place(skip)
	frame:reach(pc + 2, state)
	return false
end

function branch.JMP(frame, pc, _, state)
	frame:jumpto(frame:jumptarget(pc), state)
	return false
end

return branch

