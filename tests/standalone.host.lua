--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Reads the errors under a root that pins no program, then compiles each program file arg names into
-- the object named after it, for the standalone case (see standalone.sh).

-- before luaebpf, which puts its own copy on the path
assert(not package.searchpath("lunatik.config", package.path), "Lunatik's install is not hidden")

local luaebpf = require("luaebpf")

assert(#assert(luaebpf.errors(arg[1])) == 0, "errors were read under a root that pins no program")
for i = 2, #arg, 2 do
	local file <close> = assert(io.open(arg[i + 1], "wb"))
	assert(file:write((luaebpf.compile(arg[i]))))
end

