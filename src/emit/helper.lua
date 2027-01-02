--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Lowers a call, in a compiled function, of a function of Lunatik's API that one kernel helper answers.
-- A module declares each such function by a row it gives `bind`.
-- @module luaebpf.emit.helper

local insn     = require("luaebpf.insn")
local proto    = require("luaebpf.proto")
local abstract = require("luaebpf.emit.abstract")

local helper = {}

-- each row, by the function a program file holds for it; weak, since each compile binds the rows again
local bindings = setmetatable({}, {__mode = "k"})

local function isbound(value)
	return bindings[value.k] ~= nil
end

local reads = {}
abstract.kind(abstract.OTHER, isbound, reads)

local function checkarguments(frame, pc, ins, state, row)
	for i, constant in ipairs(row.takes) do
		local script, name = constant:match("^(.*)%.(.*)$")
		local argument = i < ins.b and state[ins.a + i].k -- past the last one, a register holds an earlier line's value
		frame:check(pc, argument == proto.script(script)[name], "%s reads %s here, and no other %s",
			row.name, constant, script:match("[^.]*$"))
	end
end

function reads.CALL(frame, pc, ins, state, callee)
	local row = bindings[callee.k]
	checkarguments(frame, pc, ins, state, row)
	frame.code:helper(proto.script("linux.bpf").func[row.helper])
	frame:setreg(ins.a, insn.reg.R0)
	state[ins.a] = abstract.value{t = row.answers}
end

---
-- Binds functions of a module of Lunatik's API, each to the kernel helper that answers it.
-- @function luaebpf.emit.helper.bind
-- @tparam string module the module's name, as a kernel script requires it
-- @tparam table rows a row per function, by the function's name: `helper`, the helper's name in the `func`
--   table of `linux.bpf`; `takes`, the one constant each argument accepts, in order, each written
--   `<kernel script>.<NAME>`, as `linux.clock.MONOTONIC`, and `{}` where the function takes none; and
--   `answers`, the type of the result, of `luaebpf.emit.abstract`
-- @treturn table the functions, by name, which the module returns
-- @raise from a function it returns, `<file>:<line>: <module>.<name> is called in a compiled function, not
--   in the body`; and from the compile of a call, `<file>:<line>: <module>.<name> reads <constant> here, and
--   no other <kind>`, `<kind>` the last part of the constant's kernel script, as `clock`, and `<path> carries
--   no 'func.<helper>': the kernel scripts under <dir> predate the compiler`
function helper.bind(module, rows)
	local bound = {}
	for name, row in pairs(rows) do
		row.name = module .. "." .. name
		bound[name] = function()
			error(row.name .. " is called in a compiled function, not in the body", 2)
		end
		bindings[bound[name]] = row
	end
	return bound
end

return helper

