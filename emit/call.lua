--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The returns, CALL and the invocation of a subprogram: a call is a method of a proxy, a call into the
-- kernel Lua runtime, or a BPF-to-BPF call to a Lua function the file declares, whose abort comes back
-- through a flag in the caller's frame.
-- @module luaebpf.emit.call

local insn   = require("luaebpf.insn")
local shared = require("luaebpf.emit.frame")
local packet = require("luaebpf.emit.packet")

local ABORTED <const> = shared.ABORTED
local BOOL    <const> = shared.BOOL
local INT     <const> = shared.INT
local NIL     <const> = shared.NIL
local PACKET  <const> = packet.PACKET

local MAXARGS <const> = 4 -- MAX_BPF_FUNC_REG_ARGS, less the register the abort pointer takes

local call = {}

-- whether the compiler holds a verdict that is none of its program type's actions
local function isoutside(actions, value)
	local k = value.k
	return shared.isinteger(value) and k ~= nil and (k < actions.first or k > actions.last)
end

-- a verdict is one of its program type's actions, which no bits of nil or of a boolean are
local function checkverdict(frame, pc, value)
	if value.t & NIL ~= 0 then -- a register carries nil and 0 as one word
		frame:refuse(pc, "the verdict may be nil here; test it first")
	end
	if value.t & BOOL ~= 0 then
		frame:refuse(pc, "the verdict may be a boolean here; return an action")
	end
	local actions = frame.unit.actions
	if isoutside(actions, value) then
		frame:refuse(pc, "the verdict %d is not %s", value.k, actions.name)
	end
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
	local value, verdict = state[i], frame.isprogram and frame.unit.actions ~= nil -- a struct_ops callback returns none
	if verdict then
		checkverdict(frame, pc, value)
	end
	frame.rettype = frame.rettype | value.t
	if frame.drop ~= "verdict" then
		frame.code:alu(insn.alu.MOV, insn.reg.R0, frame:getreg(pc, state, i, insn.reg.R0))
		if verdict then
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
	if ins.b == 0 or ins.b > 2 then
		frame:refuse(pc, "a compiled function returns at most one value")
	end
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
	if callee == nil or type(callee.k) ~= "function" then
		frame:refuse(pc, "a call through a value the compiler cannot resolve")
	end
	if debug.getinfo(callee.k, "S").what == "C" then
		frame:refuse(pc, "'%s' is not a Lua function this program file declares", callee.name or "?")
	end
end

local function parameters(frame, pc, ins, state)
	local nargs = ins.b - 1
	if nargs > MAXARGS then
		frame:refuse(pc, "a compiled function takes at most %d arguments, not %d", MAXARGS, nargs)
	end
	local params = {}
	for i = 1, nargs do
		local value = state[ins.a + i]
		local kind = value ~= nil and value.t or 0
		if kind ~= INT and kind ~= PACKET then
			frame:refuse(pc, "argument #%d is a %s, and a compiled call passes numbers and packets",
				i, shared.typename(value))
		end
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
		state[ins.a] = {t = target.rettype}
	end
end

function call.CALL(frame, pc, ins, state)
	local callee = state[ins.a]
	if ins.b == 0 or ins.c == 0 then
		frame:refuse(pc, "a call with a variable number of values cannot be compiled")
	end
	local lower = shared.handler(callee, "CALL") or subprogram
	lower(frame, pc, ins, state, callee)
	filled(frame, pc, ins, state)
end

return call

