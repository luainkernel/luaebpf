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

-- what each opcode does with a value whose type declares no handler for it, and with a register no path
-- set, declared in place below
local otherwise = {}

-- hands the value an opcode reads to the handler its type declares for the opcode, or to the opcode's
-- own, with the field or the method the opcode names, where it names one
local function dispatch(op, frame, pc, ins, state, value, name)
	local lower = value ~= nil and value:handler(op) or otherwise[op]
	lower(frame, pc, ins, state, value, name)
end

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

function otherwise.MOVE(frame, _, ins, state)
	loads.moveslot(frame, state, ins.a, ins.b)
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
	frame:jumpto(pc + 2, state)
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
function otherwise.GETFIELD(frame, pc, ins, state, container, key)
	frame:resolve(pc, state, ins.a, lookup(frame, pc, container, key, nameof(container)), key)
end

local function unwritable(frame, pc)
	frame:refuse(pc, "a table cannot be written in a compiled function")
end
otherwise.SETTABLE, otherwise.SETI = unwritable, unwritable

function otherwise.GETTABUP(frame, pc, ins, state, env, key)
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
	return shared.value{t = shared.OTHER, k = env, name = name}
end

-- a field of any upvalue table is this opcode too, not only a global, which is _ENV's field
function loads.GETTABUP(frame, pc, ins, state)
	local env = upvalueof(frame, pc, ins.b)
	dispatch("GETTABUP", frame, pc, ins, state, env, tostring(frame:constant(pc, ins.c)))
end

function loads.GETFIELD(frame, pc, ins, state)
	dispatch("GETFIELD", frame, pc, ins, state, state[ins.b], tostring(frame:constant(pc, ins.c)))
end

local function unassignable(frame, pc, _, _, env)
	if nameof(env) == "_ENV" then
		frame:refuse(pc, "a global cannot be assigned in a compiled function")
	end
	unwritable(frame, pc)
end
otherwise.SETFIELD, otherwise.SETTABUP = unassignable, unassignable

function loads.SETFIELD(frame, pc, ins, state)
	dispatch("SETFIELD", frame, pc, ins, state, state[ins.a], tostring(frame:constant(pc, ins.b)))
end

-- a global is a field of the _ENV upvalue, and so is any other upvalue table's
function loads.SETTABUP(frame, pc, ins, state)
	dispatch("SETTABUP", frame, pc, ins, state, upvalueof(frame, pc, ins.a))
end

-- Lua writes x.name = v past the 256th constant, or for a name past 40 bytes, as SETTABLE
function loads.SETTABLE(frame, pc, ins, state)
	local key = state[ins.b]
	local container = state[ins.a]
	if key ~= nil and type(key.k) == "string" then
		return dispatch("SETFIELD", frame, pc, ins, state, container, key.k)
	end
	dispatch("SETTABLE", frame, pc, ins, state, container)
end

function otherwise.GETI(frame, pc, ins, state, container)
	frame:resolve(pc, state, ins.a, lookup(frame, pc, container, ins.c, nameof(container)))
end

function otherwise.GETTABLE(frame, pc, ins, state, container)
	local key = state[ins.c]
	local name = nameof(container)
	if key == nil or key.k == nil then
		frame:refuse(pc, "'%s' is indexed by a value the compiler cannot resolve", name)
	end
	frame:resolve(pc, state, ins.a, lookup(frame, pc, container, key.k, name))
end

-- a runtime, a proxy, or a value whose type lowers a method called on it
local function hasmethods(value)
	return value ~= nil and ((value.t & shared.classes.proxy) ~= 0 or value:handler("SELF") ~= nil
		or value:handler("method") ~= nil)
end

-- the receiver is past A already, where SELF or the MOVE before GETTABLE copied it for the call
function otherwise.SELF(frame, pc, ins, state, recv, name)
	if not hasmethods(recv) then
		frame:refuse(pc, "a method call cannot be compiled")
	end
	state[ins.a] = method.new(recv, name, ins.a)
end

-- whether the instruction before is the MOVE luaK_self writes of the receiver past the method
local function isself(frame, pc, ins)
	local move = frame.proto.code[pc - 1]
	return move ~= nil and move.op == proto.opcodes.MOVE and move.a == ins.a + method.RECEIVER and move.b == ins.b
end

-- Lua writes x.name past the 256th constant, or for a name past 40 bytes, as GETTABLE, and x:name as MOVE and GETTABLE
local function byname(frame, pc, ins, state, container, name)
	if isself(frame, pc, ins) and hasmethods(container) then
		return dispatch("SELF", frame, pc, ins, state, container, name)
	end
	dispatch("GETFIELD", frame, pc, ins, state, container, name)
end

function loads.GETTABLE(frame, pc, ins, state)
	local key = state[ins.c]
	local container = state[ins.b]
	if key ~= nil and type(key.k) == "string" then
		return byname(frame, pc, ins, state, container, key.k)
	end
	dispatch("GETTABLE", frame, pc, ins, state, container)
end

function loads.SELF(frame, pc, ins, state)
	local recv = state[ins.b]
	loads.moveslot(frame, state, ins.a + method.RECEIVER, ins.b)
	dispatch("SELF", frame, pc, ins, state, recv, tostring(frame:constant(pc, ins.c)))
end

function otherwise.LEN(frame, pc)
	frame:refuse(pc, "'#' cannot be applied in a compiled function")
end

-- the opcodes that hand over the value of one register and name nothing, by the operand of the
-- instruction that names the register
local operands = {MOVE = "b", SETI = "a", GETI = "b", LEN = "b"}

for op, operand in pairs(operands) do
	loads[op] = function(frame, pc, ins, state)
		dispatch(op, frame, pc, ins, state, state[ins[operand]])
	end
end

return loads

