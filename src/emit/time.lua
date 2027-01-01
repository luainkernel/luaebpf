--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The call of `linux.time` in a compiled function, which the kernel's helper for the clock answers.
-- @module luaebpf.emit.time

local insn     = require("luaebpf.insn")
local proto    = require("luaebpf.proto")
local abstract = require("luaebpf.emit.abstract")

local time = {}

---
-- What `linux.time` is in a program file: the call of it in a compiled function is lowered, and one the
-- body makes runs this.
-- @function luaebpf.emit.time.read
-- @raise `<file>:<line>: linux.time is called in a compiled function, not in the body`
function time.read()
	error("linux.time is called in a compiled function, not in the body", 2)
end

local function istime(value)
	return value.k == time.read
end

local reads = {}
abstract.kind(abstract.OTHER, istime, reads)

function reads.CALL(frame, pc, ins, state)
	local clock = ins.b > 1 and state[ins.a + 1].k -- with no argument, the register holds an earlier line's value
	frame:check(pc, clock == proto.script("linux.clock").MONOTONIC,
		"linux.time reads linux.clock.MONOTONIC here, and no other clock")
	frame.code:helper(proto.script("linux.bpf").func.ktime_get_ns)
	frame:setreg(ins.a, insn.reg.R0)
	state[ins.a] = abstract.value{t = abstract.INT}
end

return time

