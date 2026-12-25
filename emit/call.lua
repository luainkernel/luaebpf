--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The returns, CALL and the invocation of a subprogram: a call is a method of a proxy, a call into the
-- kernel Lua runtime, or a BPF-to-BPF call to a Lua function the file declares, whose abort comes back
-- through a flag in the caller's frame.
-- @module luaebpf.emit.call

local insn     = require("luaebpf.insn")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")
local packet   = require("luaebpf.emit.packet")

local ABORTED <const> = frames.ABORTED
local BOOL    <const> = abstract.BOOL
local INT     <const> = abstract.INT
local NIL     <const> = abstract.NIL
local PACKET  <const> = packet.PACKET

local MAXARGS <const> = 4 -- MAX_BPF_FUNC_REG_ARGS, less the register the abort pointer takes

local call = {}

-- whether the compiler holds a verdict that is none of its program type's actions
local function isoutside(actions, value)
	local k = value.k
	return value:isinteger() and k ~= nil and (k < actions.first or k > actions.last)
end

-- a verdict is one of its program type's actions, which no bits of nil or of a boolean are
local function checkverdict(frame, pc, value)
	-- a register carries nil and 0 as one word
	frame:check(pc, value.t & NIL == 0, "the verdict may be nil here; test it first")
	frame:check(pc, value.t & BOOL == 0, "the verdict may be a boolean here; return an action")
	local actions = frame.unit.actions
	frame:check(pc, not isoutside(actions, value), "the verdict %d is not %s", value.k, actions.name)
end

-- a verdict the program computes outside its type's actions stops the program, as luakfunc_action
-- answers one a kernel callback returns as it answers a callback that raised, logging what it logs
local function testverdict(frame, pc, value)
	if value.k ~= nil or frame.drop == "action" then -- checkverdict held one the compiler knows
		return
	end
	local actions, invalid = frame.unit.actions, frame:stop(pc, "invalid action")
	frame.code:branchi(insn.jump.JSLT, insn.reg.R0, actions.first, invalid)
	frame.code:branchi(insn.jump.JSGT, insn.reg.R0, actions.last, invalid)
end

local function returnvalue(frame, pc, state, i)
	local value = state[i]
	if frame.isprogram then
		checkverdict(frame, pc, value)
	end
	frame.rettype = frame.rettype | value.t
	if frame.drop ~= "verdict" then
		frame.code:alu(insn.alu.MOV, insn.reg.R0, frame:getreg(pc, state, i, insn.reg.R0))
		if frame.isprogram then
			testverdict(frame, pc, value)
		end
	end
end

local function returns(frame, pc, state, i)
	frame:leave()
	if i == nil or state[i].t == NIL then -- the hook reads 'return' and 'return nil' alike
		frame.rettype = frame.rettype | NIL
		if frame.drop ~= "verdict" then
			frame.code:set(insn.reg.R0, frame.isprogram and frame.default or 0)
		end
	else
		returnvalue(frame, pc, state, i)
	end
	frame.code:exit()
	return false
end

function call.RETURN(frame, pc, ins, state)
	frame:check(pc, ins.b ~= 0 and ins.b <= 2, "a compiled function returns at most one value")
	return returns(frame, pc, state, ins.b == 2 and ins.a or nil)
end

function call.RETURN0(frame, pc, _, state)
	return returns(frame, pc, state, nil)
end

function call.RETURN1(frame, pc, ins, state)
	return returns(frame, pc, state, ins.a)
end

-- a compiled call answers with one value, so Lua fills every further result asked for with nil
local function filled(frame, pc, ins, state)
	for i = ins.a + 1, ins.a + ins.c - 2 do
		frame:resolve(pc, state, i, nil)
	end
end

local function callable(frame, pc, callee)
	frame:check(pc, callee ~= nil and type(callee.k) == "function",
		"a call through a value the compiler cannot resolve")
	frame:check(pc, debug.getinfo(callee.k, "S").what ~= "C",
		"'%s' is not a Lua function this program file declares", callee.name or "?")
end

local function parameters(frame, pc, ins, state)
	local nargs = ins.b - 1
	frame:check(pc, nargs <= MAXARGS, "a compiled function takes at most %d arguments, not %d", MAXARGS, nargs)
	local params = {}
	for i = 1, nargs do
		local value = state[ins.a + i]
		local kind = value ~= nil and value.t or 0
		frame:check(pc, kind == INT or kind == PACKET,
			"argument #%d is a %s, and a compiled call passes numbers and packets", i, abstract.typename(value))
		params[i] = kind
	end
	return params
end

local function invoke(frame, target, nargs)
	frame.code:storei(insn.reg.FP, ABORTED, 0)
	frame:address(insn.reg.R1 + nargs, ABORTED)
	frame.code:call(target.name)
	frame.code:load(insn.reg.R1, insn.reg.FP, ABORTED)
	frame.code:branchi(insn.jump.JNE, insn.reg.R1, 0, frame:abort())
end

local function subprogram(frame, pc, ins, state, callee)
	callable(frame, pc, callee)
	local params = parameters(frame, pc, ins, state)
	local target = frame.unit.subprogram(frame, pc, callee.k, callee.name, params)
	for i = 1, #params do
		frame:move(frame:fetch(ins.a + i, insn.reg.R0 + i), insn.reg.R0 + i)
	end
	invoke(frame, target, #params)
	if ins.c > 1 then
		frame:setreg(ins.a, insn.reg.R0)
		state[ins.a] = abstract.value{t = target.rettype}
	end
end

function call.CALL(frame, pc, ins, state)
	local callee = state[ins.a]
	frame:check(pc, ins.b ~= 0 and ins.c ~= 0, "a call with a variable number of values cannot be compiled")
	local lower = callee ~= nil and callee:handler("CALL") or subprogram
	lower(frame, pc, ins, state, callee)
	filled(frame, pc, ins, state)
end

return call

