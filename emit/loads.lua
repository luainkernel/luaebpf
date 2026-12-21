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
local shared = require("luaebpf.emit.frame")
local method = require("luaebpf.emit.method")

local loads = {}

---
-- Lua register `a` := Lua register `b`: the word where the kernel holds one, and the value in the
-- state.
-- @function luaebpf.emit.loads.moveslot
-- @tparam table frame the frame of the function being lowered
-- @tparam table state the abstract state, a value per Lua register
-- @tparam integer a the Lua register written
-- @tparam integer b the Lua register read
function loads.moveslot(frame, state, a, b)
	local value = state[b]
	if value ~= nil and (value.t & (shared.classes.word | shared.classes.proxy)) ~= 0 then
		frame:setreg(a, frame:fetch(b, insn.reg.R1))
	end
	state[a] = value
end

local function moved(frame, _, ins, state)
	loads.moveslot(frame, state, ins.a, ins.b)
end

function loads.MOVE(frame, pc, ins, state)
	local source = state[ins.b]
	local move = shared.handler(source, "MOVE") or moved
	move(frame, pc, ins, state, source)
end

function loads.LOADI(frame, pc, ins, state)
	frame:resolve(pc, state, ins.a, ins.sbx)
end

function loads.LOADK(frame, pc, ins, state)
	frame:resolve(pc, state, ins.a, frame:constant(pc, ins.bx))
end

function loads.LOADKX(frame, pc, ins, state)
	local extra = frame.proto.code[pc + 1]
	if extra == nil or extra.op ~= proto.opcodes.EXTRAARG then
		frame:refuse(pc, "LOADKX is not followed by EXTRAARG")
	end
	frame:resolve(pc, state, ins.a, frame:constant(pc, extra.ax))
	frame:reach(pc + 2, state)
	return false
end

function loads.LOADFALSE(frame, pc, ins, state)
	frame:resolve(pc, state, ins.a, false)
end

function loads.LOADTRUE(frame, pc, ins, state)
	frame:resolve(pc, state, ins.a, true)
end

function loads.LFALSESKIP(frame, pc, ins, state)
	frame:resolve(pc, state, ins.a, false)
	frame.code:jump(frame:labelof(pc + 2))
	frame:reach(pc + 2, state)
	return false
end

function loads.LOADNIL(frame, pc, ins, state)
	for i = ins.a, ins.a + ins.b do
		frame:resolve(pc, state, i, nil)
	end
end

local function upvalue(frame, pc, i)
	local name, value = debug.getupvalue(frame.fn, i + 1)
	if name == nil then
		frame:refuse(pc, "upvalue #%d does not exist", i + 1)
	end
	return value, name
end

function loads.GETUPVAL(frame, pc, ins, state)
	local value, name = upvalue(frame, pc, ins.b)
	frame:resolve(pc, state, ins.a, value, name)
end

local function lookup(frame, pc, container, key, name)
	if container == nil or type(container.k) ~= "table" then
		frame:refuse(pc, "'%s' is read from a value the compiler cannot resolve", name)
	end
	return container.k[key]
end

-- the name a refusal gives a container that carries none
local function nameof(container)
	return container ~= nil and container.name or "a table"
end

-- a table the body holds is read when the function is compiled, and its field becomes a constant
local function field(frame, pc, ins, state, container, key)
	frame:resolve(pc, state, ins.a, lookup(frame, pc, container, key, nameof(container)), key)
end

local function unwritable(frame, pc)
	frame:refuse(pc, "a table cannot be written in a compiled function")
end

local function global(frame, pc, ins, state, env, key)
	local upname = env.name
	local value = lookup(frame, pc, env, key, upname)
	if value == nil then
		local read = upname == "_ENV" and string.format("global '%s'", key) or string.format("'%s.%s'", upname, key)
		frame:refuse(pc, "%s is not a compile-time value", read)
	end
	frame:resolve(pc, state, ins.a, value, key)
end

-- an upvalue the opcode reads a field of is a value the compiler holds, which no register carries
local function upvalueof(frame, pc, i)
	local env, name = upvalue(frame, pc, i)
	return {t = shared.OTHER, k = env, name = name}
end

-- a field of any upvalue table is this opcode too, not only a global, which is _ENV's field
function loads.GETTABUP(frame, pc, ins, state)
	local env = upvalueof(frame, pc, ins.b)
	local key = tostring(frame:constant(pc, ins.c))
	local read = shared.handler(env, "GETTABUP") or global
	read(frame, pc, ins, state, env, key)
end

function loads.GETFIELD(frame, pc, ins, state)
	local key = tostring(frame:constant(pc, ins.c))
	local container = state[ins.b]
	local read = shared.handler(container, "GETFIELD") or field
	read(frame, pc, ins, state, container, key)
end

function loads.SETFIELD(frame, pc, ins, state)
	local container = state[ins.a]
	local write = shared.handler(container, "SETFIELD") or unwritable
	write(frame, pc, ins, state, container)
end

local function unassignable(frame, pc, _, _, env)
	if env.name == "_ENV" then
		frame:refuse(pc, "a global cannot be assigned in a compiled function")
	end
	unwritable(frame, pc)
end

-- a global is a field of the _ENV upvalue, and so is any other upvalue table's
function loads.SETTABUP(frame, pc, ins, state)
	local env = upvalueof(frame, pc, ins.a)
	local write = shared.handler(env, "SETTABUP") or unassignable
	write(frame, pc, ins, state, env)
end

function loads.SETTABLE(frame, pc, ins, state)
	local container = state[ins.a]
	local write = shared.handler(container, "SETTABLE") or unwritable
	write(frame, pc, ins, state, container)
end

function loads.SETI(frame, pc, ins, state)
	local container = state[ins.a]
	local write = shared.handler(container, "SETI") or unwritable
	write(frame, pc, ins, state, container)
end

local function element(frame, pc, ins, state, container)
	frame:resolve(pc, state, ins.a, lookup(frame, pc, container, ins.c, nameof(container)))
end

function loads.GETI(frame, pc, ins, state)
	local container = state[ins.b]
	local read = shared.handler(container, "GETI") or element
	read(frame, pc, ins, state, container)
end

local function indexed(frame, pc, ins, state, container)
	local key = state[ins.c]
	local name = nameof(container)
	if key == nil or key.k == nil then
		frame:refuse(pc, "'%s' is indexed by a value the compiler cannot resolve", name)
	end
	frame:resolve(pc, state, ins.a, lookup(frame, pc, container, key.k, name))
end

function loads.GETTABLE(frame, pc, ins, state)
	local container = state[ins.b]
	local read = shared.handler(container, "GETTABLE") or indexed
	read(frame, pc, ins, state, container)
end

-- what a method is read off: a proxy, or a value whose type lowers a method called on it
local function receiver(value)
	return value ~= nil and ((value.t & shared.classes.proxy) ~= 0 or shared.handler(value, "method") ~= nil)
end

-- the receiver goes to A+1 and the method to A, which the call then reads back
local function readmethod(frame, pc, ins, state, recv)
	if not receiver(recv) then
		frame:refuse(pc, "a method call cannot be compiled")
	end
	loads.moveslot(frame, state, ins.a + 1, ins.b)
	state[ins.a] = method.new(recv, tostring(frame:constant(pc, ins.c)))
end

function loads.SELF(frame, pc, ins, state)
	local recv = state[ins.b]
	local read = shared.handler(recv, "SELF") or readmethod
	read(frame, pc, ins, state, recv)
end

local function nolength(frame, pc)
	frame:refuse(pc, "'#' cannot be applied in a compiled function")
end

function loads.LEN(frame, pc, ins, state)
	local value = state[ins.b]
	local length = shared.handler(value, "LEN") or nolength
	length(frame, pc, ins, state, value)
end

return loads

