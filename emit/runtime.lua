--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- A call into the kernel Lua runtime, through the run method SELF reads off it: the kfunc of the
-- program's type, handed the runtime's key, the arguments and the context, and the answer it
-- returns, which the program tests before it reads.
-- @module luaebpf.emit.runtime

local insn     = require("luaebpf.insn")
local abstract = require("luaebpf.emit.abstract")
local frames   = require("luaebpf.emit.frame")
local packet   = require("luaebpf.emit.packet")
local method   = require("luaebpf.emit.method")

-- what each opcode that reads a value does, of a runtime the body holds and of the method SELF reads off
-- one, declared in place below
local runtimereads, runreads = {}, {}

local ANSWER <const> = abstract.type("runtime answer", "word", "untested", "optional")
local RUN    <const> = abstract.type("runtime method", "method", runreads)

local CTXREG  <const> = 0  -- the program's parameter, which the call passes as the context
local NUL     <const> = 1  -- the byte key__sz counts past the key, which the kfunc writes in place
local INTSIZE <const> = 4  -- the kfunc answers an int

local UNBOUND <const> = "a runtime is called through its method; write %s"

local proxy = {} -- no method: it marks what lunatik.runtime returns, which SELF and CALL look for

local runtime = {proxy = proxy}

-- whether a value the compiler holds is a runtime lunatik.runtime returned
local function isproxy(value)
	return getmetatable(value.k) == proxy
end
abstract.kind(abstract.OTHER, isproxy, runtimereads)

-- the key's bytes NUL-padded to whole words, each read in the byte order a store writes it in
local function keywords(frame, key)
	local count = (#key + NUL + frames.SLOT - 1) // frames.SLOT
	local padded = key .. ("\0"):rep(count * frames.SLOT - #key)
	local order = (frame.unit.bigendian and ">" or "<") .. "i8"
	local words = {}
	for i = 1, count do
		table.insert(words, (string.unpack(order, padded, (i - 1) * frames.SLOT + 1)))
	end
	return words
end

-- the call a refusal tells the program to write
local function written(value)
	return string.format("'%s:run(...)'", value.name or "runtime")
end

-- 'r:run' reads the one method a runtime has, the kfunc's own verb
function runtimereads.SELF(frame, pc, ins, state, recv, name)
	frame:check(pc, name == "run", "a runtime has no method '%s'; write %s", name, written(recv))
	state[ins.a] = abstract.value{t = RUN, name = recv.name, recv = recv, register = ins.a}
end

local function arguments(frame, pc, ins, state)
	local nargs = ins.b - 1 - method.RECEIVER
	for i = 1, nargs do
		local value = state[ins.a + method.RECEIVER + i]
		frame:check(pc, abstract.isinteger(value), "argument #%d is a %s, and a call into the runtime passes numbers",
			i, abstract.typename(value))
	end
	return nargs
end

local function placed(frame, pc, state, callee)
	frame:check(pc, frame.isprogram, "%s can only be called from the program's own function", callee:named("a runtime"))
	local ctx = state[CTXREG]
	frame:check(pc, ctx ~= nil and ctx.t == packet.CTX,
		"a call into the runtime passes the context, which the program's parameter does not hold")
end

-- the kfunc reads the key and the arguments by address, so both go below the frame
local function stage(frame, pc, ins, state, key, nargs)
	local code, words = frame.code, keywords(frame, key)
	local at = frame:below(pc, (#words + nargs) * frames.SLOT)
	local args = at + #words * frames.SLOT
	for i, word in ipairs(words) do
		code:set(insn.reg.R1, word)
		code:store(insn.reg.FP, at + (i - 1) * frames.SLOT, insn.reg.R1)
	end
	for i = 1, nargs do
		code:store(insn.reg.FP, args + (i - 1) * frames.SLOT,
			frame:getreg(pc, state, ins.a + method.RECEIVER + i, insn.reg.R1))
	end
	return at, args
end

local function pass(frame, key, at, args, nargs)
	local code = frame.code
	frame:address(insn.reg.R1, at)
	code:set(insn.reg.R2, #key + NUL)
	frame:move(frame:fetch(CTXREG, insn.reg.R3), insn.reg.R3)
	if nargs == 0 then
		code:set(insn.reg.R4, 0) -- the verifier takes a null pointer where the size is zero
	else
		frame:address(insn.reg.R4, args)
	end
	code:set(insn.reg.R5, nargs * frames.SLOT)
end

function runtimereads.CALL(frame, pc, _, _, callee)
	frame:refuse(pc, UNBOUND, written(callee))
end

-- read by GETTABLE, run may sit in a variable and be called from another register, or on another value
function runreads.CALL(frame, pc, ins, state, callee)
	frame:check(pc, method.isbound(ins, state, callee), UNBOUND, written(callee))
	placed(frame, pc, state, callee)
	local code, key, nargs = frame.code, callee.recv.k.key, arguments(frame, pc, ins, state)
	local at, args = stage(frame, pc, ins, state, key, nargs)
	pass(frame, key, at, args, nargs)
	code:kfunc(frame.unit.kfunc)
	table.insert(frame.calls, {line = frame.proto.lines[pc], key = key})
	if ins.c > 1 then
		frame:extend(insn.reg.R0, INTSIZE)
		frame:setreg(ins.a, insn.reg.R0)
		state[ins.a] = abstract.value{t = ANSWER, name = callee.name}
	end
end

return runtime

