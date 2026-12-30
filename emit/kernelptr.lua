--
-- SPDX-FileCopyrightText: (c) 2026 Ashwani Kumar Kamal <ashwanikamal.im421@gmail.com>
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- A kernel pointer, and the kfunc forward that is the only thing a compiled function may do with one.
--
-- A `struct_ops` callback receives kernel pointers, a `struct task_struct *` among them: a value the
-- verifier trusts, read out of the context array and typed from the member's prototype
-- (`doc/design/luaebpf/kernel-notes.md`), which only a kfunc may consume. The compiler holds it in a
-- register, as a proxy, so a `MOVE` carries its word, and refuses every opcode that would read it:
-- it has no word the kernel reads here, so `luaebpf.emit.frame.stackframe:getreg` refuses it where the
-- arithmetic, a return or a store reaches for one, and the opcodes that read a value by its type are
-- refused with a line of their own. A forward is the value the body holds that a compiled function
-- calls to hand a kfunc its arguments, a kernel pointer by its word and a number by its value, in the
-- order the kernel's prototype takes them.
-- @module luaebpf.emit.kernelptr

local insn     = require("luaebpf.insn")
local abstract = require("luaebpf.emit.abstract")

-- what each opcode that reads a kernel pointer does, and what a forward does when it is called
local pointerreads, forwardreads = {}, {}

local KERNEL_POINTER <const> = abstract.type("kernel pointer", "proxy", pointerreads)

local REFUSED <const> = "a kernel pointer may only be passed to a kfunc"

-- marks a kfunc forward the body holds, which a call lowers to the kfunc of that name
local forward = {}

-- every opcode but MOVE, which otherwise carries a proxy's word and value, refuses a kernel pointer
local function refuse(frame, pc)
	frame:refuse(pc, REFUSED)
end
for _, op in ipairs({"GETFIELD", "SETFIELD", "GETTABUP", "SETTABUP", "GETI", "SETI", "GETTABLE",
	"SETTABLE", "LEN", "SELF", "method", "CALL"}) do
	pointerreads[op] = refuse
end

-- whether a value the body holds is a forward kernelptr.forward returned
local function isforward(value)
	return getmetatable(value.k) == forward
end
abstract.kind(abstract.OTHER, isforward, forwardreads)

-- the register the i-th argument of a kfunc call takes, R1 through R5
local function argreg(i)
	return insn.reg.R1 + i - 1
end

-- a call to the kfunc the forward names: each argument passed in its register, a kernel pointer by
-- its word, read with `fetch` where `getreg` would refuse it, and a number by its value, in the order
-- the kernel's prototype takes them; the kfunc's answer, which a void one leaves undefined, is unread
function forwardreads.CALL(frame, pc, ins, state, callee)
	local fwd = callee.k
	local nargs = ins.b - 1
	frame:check(pc, ins.c == 1, "'%s' returns no value in a compiled function", fwd.name)
	frame:check(pc, nargs == #fwd.kinds, "'%s' takes %d arguments, not %d", fwd.name, #fwd.kinds, nargs)
	for i = 1, nargs do
		local value, reg = state[ins.a + i], argreg(i)
		if fwd.kinds[i] == "pointer" then
			frame:check(pc, value ~= nil and value.t == KERNEL_POINTER,
				"'%s' takes a kernel pointer as argument #%d", fwd.name, i)
			frame:move(frame:fetch(ins.a + i, reg), reg)
		else
			frame:checktype(pc, abstract.isinteger(value), fwd.name, "a number", value)
			frame:move(frame:getreg(pc, state, ins.a + i, reg), reg)
		end
	end
	frame.code:kfunc(fwd.name)
end

local kernelptr = {KERNEL_POINTER = KERNEL_POINTER}

---
-- A kfunc forward the program file's body holds, which a compiled function calls to hand the kfunc
-- `name` its arguments.
-- @function luaebpf.emit.kernelptr.forward
-- @tparam string name the kfunc's name
-- @tparam table kinds one per argument in order, `"pointer"` for a kernel pointer, `"number"` otherwise
-- @treturn table the forward
function kernelptr.forward(name, kinds)
	return setmetatable({name = name, kinds = kinds}, forward)
end

return kernelptr

