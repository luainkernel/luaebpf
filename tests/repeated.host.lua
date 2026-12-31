--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Compiles a program file again and again in one process, for the callback case (see callback.sh).

local luaebpf = require("luaebpf")

-- a process can declare 64 types, so a compile that declared one each time would fail by the 65th
local COMPILES <const> = 65

local program = arg[1]
local first = luaebpf.compile(program)
for count = 2, COMPILES do
	assert(luaebpf.compile(program) == first, "another object at compile " .. count)
end

