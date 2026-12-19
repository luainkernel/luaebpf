--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- MOVE, the LOAD opcodes, GETUPVAL, the table and field opcodes, SELF and LEN: a value the file body
-- computed becomes a constant of the program, and a value of a type that declares a handler for the
-- opcode, a map the body declared, the context or a struct map value among them, is read by it.
-- @module luaebpf.emit.loads

local insn   = require("luaebpf.insn")
local proto  = require("luaebpf.proto")
local frame  = require("luaebpf.emit.frame")
local packet = require("luaebpf.emit.packet")

-- what a method SELF read off its receiver does, called
local methodreads = {}

local METHOD <const> = frame.type("method", methodreads)

local loads = {}

---
-- Lua register `a` := Lua register `b`: the word where the kernel holds one, and the value in the
-- state.
-- @function luaebpf.emit.loads.moveslot
-- @tparam table f the frame of the function being lowered
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer a the Lua register written
-- @tparam integer b the Lua register read
local function moveslot(f, state, a, b)
	local value = state[b]
	if value ~= nil and (value.t & (frame.classes.word | frame.classes.proxy)) ~= 0 then
		frame.setreg(f, a, frame.fetch(f, b, insn.reg.R1))
	end
	state[a] = value
end
loads.moveslot = moveslot

function loads.MOVE(f, _, ins, state)
	moveslot(f, state, ins.a, ins.b)
end

function loads.LOADI(f, pc, ins, state)
	frame.resolve(f, pc, state, ins.a, ins.sbx)
end

function loads.LOADK(f, pc, ins, state)
	frame.resolve(f, pc, state, ins.a, frame.constant(f, pc, ins.bx))
end

function loads.LOADKX(f, pc, ins, state)
	local extra = f.proto.code[pc + 1]
	if extra == nil or extra.op ~= proto.opcodes.EXTRAARG then
		frame.refuse(f, pc, "LOADKX is not followed by EXTRAARG")
	end
	frame.resolve(f, pc, state, ins.a, frame.constant(f, pc, extra.ax))
	frame.reach(f, pc + 2, state)
	return false
end

function loads.LOADFALSE(f, pc, ins, state)
	frame.resolve(f, pc, state, ins.a, false)
end

function loads.LOADTRUE(f, pc, ins, state)
	frame.resolve(f, pc, state, ins.a, true)
end

function loads.LFALSESKIP(f, pc, ins, state)
	frame.resolve(f, pc, state, ins.a, false)
	f.code:jump(frame.labelof(f, pc + 2))
	frame.reach(f, pc + 2, state)
	return false
end

function loads.LOADNIL(f, pc, ins, state)
	for i = ins.a, ins.a + ins.b do
		frame.resolve(f, pc, state, i, nil)
	end
end

local function upvalue(f, pc, i)
	local name, value = debug.getupvalue(f.fn, i + 1)
	if name == nil then
		frame.refuse(f, pc, "upvalue #%d does not exist", i + 1)
	end
	return value, name
end

function loads.GETUPVAL(f, pc, ins, state)
	local value, name = upvalue(f, pc, ins.b)
	frame.resolve(f, pc, state, ins.a, value, name)
end

local function lookup(f, pc, container, key, name)
	if container == nil or type(container.k) ~= "table" then
		frame.refuse(f, pc, "'%s' is read from a value the compiler cannot resolve", name)
	end
	return container.k[key]
end

-- the name a refusal gives a container that carries none
local function nameof(container)
	return container ~= nil and container.name or "a table"
end

-- a table the body holds is read when the function is compiled, and its field becomes a constant
local function field(f, pc, ins, state, container, key)
	frame.resolve(f, pc, state, ins.a, lookup(f, pc, container, key, nameof(container)), key)
end

local function unwritable(f, pc)
	frame.refuse(f, pc, "a table cannot be written in a compiled function")
end

local function global(f, pc, ins, state, env, key)
	local upname = env.name
	local value = lookup(f, pc, env, key, upname)
	if value == nil then
		local read = upname == "_ENV" and string.format("global '%s'", key) or string.format("'%s.%s'", upname, key)
		frame.refuse(f, pc, "%s is not a compile-time value", read)
	end
	frame.resolve(f, pc, state, ins.a, value, key)
end

-- an upvalue the opcode reads a field of is a value the compiler holds, which no register carries
local function upvalueof(f, pc, i)
	local env, name = upvalue(f, pc, i)
	return {t = frame.OTHER, k = env, name = name}
end

-- a field of any upvalue table is this opcode too, not only a global, which is _ENV's field
function loads.GETTABUP(f, pc, ins, state)
	local env = upvalueof(f, pc, ins.b)
	local key = tostring(frame.constant(f, pc, ins.c))
	local read = frame.handler(env, "GETTABUP") or global
	read(f, pc, ins, state, env, key)
end

function loads.GETFIELD(f, pc, ins, state)
	local key = tostring(frame.constant(f, pc, ins.c))
	local container = state[ins.b]
	local read = frame.handler(container, "GETFIELD") or field
	read(f, pc, ins, state, container, key)
end

function loads.SETFIELD(f, pc, ins, state)
	local container = state[ins.a]
	local write = frame.handler(container, "SETFIELD") or unwritable
	write(f, pc, ins, state, container)
end

local function unassignable(f, pc, _, _, env)
	if env.name == "_ENV" then
		frame.refuse(f, pc, "a global cannot be assigned in a compiled function")
	end
	unwritable(f, pc)
end

-- a global is a field of the _ENV upvalue, and so is any other upvalue table's
function loads.SETTABUP(f, pc, ins, state)
	local env = upvalueof(f, pc, ins.a)
	local write = frame.handler(env, "SETTABUP") or unassignable
	write(f, pc, ins, state, env)
end

function loads.SETTABLE(f, pc, ins, state)
	local container = state[ins.a]
	local write = frame.handler(container, "SETTABLE") or unwritable
	write(f, pc, ins, state, container)
end

function loads.SETI(f, pc, ins, state)
	local container = state[ins.a]
	local write = frame.handler(container, "SETI") or unwritable
	write(f, pc, ins, state, container)
end

local function element(f, pc, ins, state, container)
	frame.resolve(f, pc, state, ins.a, lookup(f, pc, container, ins.c, nameof(container)))
end

function loads.GETI(f, pc, ins, state)
	local container = state[ins.b]
	local read = frame.handler(container, "GETI") or element
	read(f, pc, ins, state, container)
end

local function indexed(f, pc, ins, state, container)
	local key = state[ins.c]
	local name = nameof(container)
	if key == nil or key.k == nil then
		frame.refuse(f, pc, "'%s' is indexed by a value the compiler cannot resolve", name)
	end
	frame.resolve(f, pc, state, ins.a, lookup(f, pc, container, key.k, name))
end

function loads.GETTABLE(f, pc, ins, state)
	local container = state[ins.b]
	local read = frame.handler(container, "GETTABLE") or indexed
	read(f, pc, ins, state, container)
end

-- what a method is read off: a proxy, or a value whose type lowers a method called on it
local function receiver(value)
	return value ~= nil and ((value.t & frame.classes.proxy) ~= 0 or frame.handler(value, "method") ~= nil)
end

-- the receiver goes to A+1 and the method to A, which the call then reads back
local function method(f, pc, ins, state, recv)
	if not receiver(recv) then
		frame.refuse(f, pc, "a method call cannot be compiled")
	end
	moveslot(f, state, ins.a + 1, ins.b)
	state[ins.a] = {t = METHOD, name = tostring(frame.constant(f, pc, ins.c)), recv = recv}
end

function loads.SELF(f, pc, ins, state)
	local recv = state[ins.b]
	local read = frame.handler(recv, "SELF") or method
	read(f, pc, ins, state, recv)
end

-- the call is the lowering the receiver's type declares for a method of its own
function methodreads.CALL(f, pc, ins, state, callee)
	local call = frame.handler(callee.recv, "method") or packet.nomethod
	call(f, pc, ins, state, callee)
end

local function nolength(f, pc)
	frame.refuse(f, pc, "'#' cannot be applied in a compiled function")
end

function loads.LEN(f, pc, ins, state)
	local value = state[ins.b]
	local length = frame.handler(value, "LEN") or nolength
	length(f, pc, ins, state, value)
end

return loads

