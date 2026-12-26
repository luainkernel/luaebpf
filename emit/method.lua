--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- A method a compiled function reads off a receiver, `x:name(...)`: the value `SELF` leaves in the
-- method's register, which carries the receiver it was read off, and the hold of the `CALL` that
-- follows to that receiver, which the lowering of the method is made for.
-- @module luaebpf.emit.method

local abstract = require("luaebpf.emit.abstract")
local packet   = require("luaebpf.emit.packet")

-- what a method SELF read off its receiver does, called
local reads = {}

local METHOD <const> = abstract.type("method", "method", reads)

local method = {}

---
-- Where a method call passes its receiver: the register past the method's, `R[A+1]` of `OP_SELF` and
-- of the `OP_CALL` after it (lua/lopcodes.h), the call's first argument.
-- @field luaebpf.emit.method.RECEIVER
method.RECEIVER = 1

---
-- The method `name` read off `recv` into `register`.
-- @function luaebpf.emit.method.new
-- @tparam table recv the receiver's value in the abstract state
-- @tparam string name
-- @tparam integer register the Lua register the method is read into
-- @treturn table the value of the method's register
function method.new(recv, name, register)
	return abstract.value{t = METHOD, name = name, recv = recv, register = register}
end

-- what a call passes where a method call passes its receiver, `abstract.unset` for a call of no argument:
-- OP_CALL's B counts the arguments plus one
local function receiverof(ins, state)
	return ins.b - 1 >= method.RECEIVER and state[ins.a + method.RECEIVER] or abstract.unset
end

---
-- Whether a call is of a method from the register the method was read into, and passes the receiver the
-- method was read off.
-- @function luaebpf.emit.method.isbound
-- @tparam table ins the `CALL`
-- @tparam table state the abstract state at the call
-- @tparam table callee the method, the value of the call's register
-- @treturn boolean
function method.isbound(ins, state, callee)
	return callee.register == ins.a and callee.recv:same(receiverof(ins, state))
end

-- the receiver a method takes, as a refusal names it: the packet's name is the method that gave it, not
-- one of the source
local function expected(recv)
	local name = recv:held() and recv:named()
	return "the " .. recv:typename() .. (name and " " .. name or "")
end

-- a join keeps the method a loop's first pass read, while a later pass may pass another receiver
local function checkreceiver(frame, pc, ins, state, callee)
	local recv = receiverof(ins, state)
	frame:checktype(pc, callee.recv:same(recv), callee.name, expected(callee.recv), recv)
	-- a variable may hold either of two methods, of which a join keeps one
	frame:check(pc, callee.register == ins.a, "'%s' is called through a variable, not where it was read", callee.name)
end

-- the call is the lowering the receiver's type declares for a method of its own
function reads.CALL(frame, pc, ins, state, callee)
	checkreceiver(frame, pc, ins, state, callee)
	local call = callee.recv:handler("method") or packet.nomethod
	call(frame, pc, ins, state, callee)
end

return method

