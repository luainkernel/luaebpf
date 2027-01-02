--
-- SPDX-FileCopyrightText: (c) 2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Calls luaebpf.links.pins, luaebpf.stop and luaebpf.run with one descriptor free, on the object arg names
-- first, the root it names next and the device it names last, for the command case (see command.sh).

local luaebpf = require("luaebpf")
local links   = require("luaebpf.links")

local held = {}
local file = io.open("/dev/null")
while file do
	table.insert(held, file)
	file = io.open("/dev/null")
end
held[#held]:close() -- a pipe takes two

print(links.pins(arg[2]))
print(luaebpf.stop(arg[2]))
print(luaebpf.run(arg[1], arg[2], arg[3]))

