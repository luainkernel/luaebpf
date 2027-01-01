--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Loads an object and attaches those of its programs a comma-separated list names, in the object's order,
-- for the links case (see links.sh): <object> <root> <device> <names> [<where> [<the pin of a link, or a root>]].
-- Prints each program's name, its id or its object before the load, its id after it, and the one its
-- link's pin holds, or the message of a refused attach.

local loader = require("luaebpf.loader")
local links  = require("luaebpf.links")

local path, root, device, names, where, beside = table.unpack(arg)

local function info(pinned)
	return assert(assert(loader.openlink(pinned)):info())
end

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
assert(object:load())
local loaded = listed(object:programs())

local relative = beside and beside:match("%-link$") and info(beside).id or beside
local attached, message = links.attach(loaded, root, device, where, relative)
if not attached then
	print(message)
	os.exit(1)
end
for i, program in ipairs(loaded) do
	local running = info(string.format("%s/%s-%s-link", root, program.name, device)).program
	print(program.name, opened[i].id or opened[i].program or "-", program.id, running)
end

