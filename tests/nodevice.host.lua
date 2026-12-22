--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Runs the object arg names first under the root arg names next with no device, for the command case
-- (see command.sh).

local luaebpf = require("luaebpf")

local ran, message = luaebpf.run(arg[1], arg[2])
assert(ran == nil and message:find("bad argument", 1, true),
	"a run with no device answered: " .. tostring(message))

