--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Loads an object and attaches those of its programs a comma-separated list names, in the object's order,
-- for the links case (see links.sh): <object> <root> <device> <names> [<where> [<the pin of a link>]].
-- Prints each program's name, its id before the load and after it, and the one its link's pin holds, or
-- the message of a refused attach.

local loader = require("luaebpf.loader")
local links  = require("luaebpf.links")

local path, root, device, names, where, pin = table.unpack(arg)

local function listed(programs)
	local found = {}
	for _, program in ipairs(programs) do
		if ("," .. names .. ","):find("," .. program.name .. ",", 1, true) then
			table.insert(found, program)
		end
	end
	return found
end

local object = assert(loader.open(path))
local opened = listed(object:programs())
assert(object:load(root))
local loaded = listed(object:programs())

local attached, message = links.attach(loaded, root, device, where, pin and assert(loader.linkid(pin)))
if not attached then
	print(message)
	os.exit(1)
end
for i, program in ipairs(loaded) do
	local info = assert(loader.linkinfo(string.format("%s/%s-%s-link", root, program.name, device)))
	print(program.name, opened[i].id or "-", program.id, info.program)
end

