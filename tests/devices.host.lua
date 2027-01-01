--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Calls a function of luaebpf.links on the root of a run for the links case (see links.sh): <function> <root>
-- [<devices, a comma between them> [<where> [<the root of another run>]]].
-- Prints each pin or each device and its pins where the call answers them, or the message of a refused one.

local links = require("luaebpf.links")

local name, root, listed, where, relative = table.unpack(arg)

local devices = {}
for device in (listed or ""):gmatch("[^,]+") do
	table.insert(devices, device)
end

local answer, message = links[name](root, devices, where, relative)
if not answer then
	print(message)
	os.exit(1)
end
local lines = {}
for key, value in pairs(answer ~= true and answer or {}) do
	table.insert(lines, type(value) == "table" and key .. " " .. table.concat(value, " ") or value)
end
table.sort(lines)
for _, line in ipairs(lines) do
	print(line)
end

