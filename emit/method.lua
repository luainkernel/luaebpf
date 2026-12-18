--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- A method a compiled function reads off a receiver, `x:name(...)`: the value `SELF` leaves in the
-- method's register, which carries the receiver it was read off, and the hold of the `CALL` that
-- follows to that receiver, which the lowering of the method is made for.
-- @module luaebpf.emit.method

local frame = require("luaebpf.emit.frame")

local method = {}

--- The type of a register that holds a method read off its receiver.
-- @field luaebpf.emit.method.METHOD
method.METHOD = frame.type("method")

--- Where a method call passes its receiver: the register past the method's, `R[A+1]` of `OP_SELF` and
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
	return {t = method.METHOD, name = name, recv = recv, register = register}
end

-- what a call passes where a method call passes its receiver, nil for a call of no argument: OP_CALL's B
-- counts the arguments plus one
local function receiverof(ins, state)
	if ins.b - 1 >= method.RECEIVER then
		return state[ins.a + method.RECEIVER]
	end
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
	return callee.register == ins.a and frame.same(receiverof(ins, state), callee.recv)
end

---
-- Holds a call of a method to the receiver the method was read off. A join keeps the method a loop's
-- first pass read, while the receiver the call passes may be another value on a later pass, through
-- which the lowering made for the first would read.
-- @function luaebpf.emit.method.checkreceiver
-- @tparam table f the frame
-- @tparam integer pc the call
-- @tparam table ins the `CALL`
-- @tparam table state the abstract state at the call
-- @tparam table callee the method, the value of the call's register
-- @raise `<file>:<line>: '<name>' takes the <receiver>, not a <type>`, or `'<name>' is called through
--   a variable, not where it was read`
function method.checkreceiver(f, pc, ins, state, callee)
	local recv = receiverof(ins, state)
	if not frame.same(recv, callee.recv) then
		frame.refusetype(f, pc, callee.name, "the " .. frame.typename(callee.recv), recv)
	end
	if callee.register ~= ins.a then -- a variable may hold either of two methods, of which a join keeps one
		frame.refuse(f, pc, "'%s' is called through a variable, not where it was read", callee.name)
	end
end

return method

