--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Drives luaebpf.loader's calls for the relink case (see relink.sh): prints what a call reads, a line
-- per program, map or link, or what a call that refused answered, and exits 1 where one refused.
--   hastcx                    exits 0 where the loader attaches tcx
--   linkinfo <pin>            the link's type, its hook and its program's id
--   chain <device> <hook>     the program's id and the link's of each program on the hook's tcx chain
--   mapinfo <pin>             the map's type, key, value, entries and flags
--   programs <object>         each program's name, type and hook
--   maps <object>             each declared map's name, type, key, value, entries and flags
--   replace <object> <root> <names> [<pin>=<program>...]
--                             loads the object with the names, a comma-separated list or "-" for
--                             none, and updates each link to its program
--   pin <object> <root> <names> [<pin>=<program>...]
--                             replace, and then pins the maps the load created

local loader = require("luaebpf.loader")

local commands = {}

-- what a call answered, or the step and the message it refused with printed, and exit 1
local function answered(step, value, message)
	if not value then
		print(step .. ": " .. message)
		os.exit(1)
	end
	return value
end

local function line(...)
	local words = {}
	for i = 1, select("#", ...) do
		words[i] = tostring((select(i, ...)) or "-")
	end
	print(table.concat(words, " "))
end

local function map(info)
	return info.type, info.key, info.value, info.entries, info.flags
end

function commands.hastcx()
	os.exit(loader.chain ~= nil)
end

function commands.linkinfo(path)
	local info = answered("read", loader.linkinfo(path))
	line(info.type, info.hook, info.program)
end

function commands.chain(device, hook)
	for _, held in ipairs(answered("read", loader.chain(device, hook))) do
		line(held.program, held.link)
	end
end

function commands.mapinfo(path)
	line(map(answered("read", loader.mapinfo(path))))
end

function commands.programs(path)
	for _, program in ipairs(answered("open", loader.open(path)):programs()) do
		line(program.name, program.type, program.hook)
	end
end

function commands.maps(path)
	for _, declared in ipairs(answered("open", loader.open(path)):maps()) do
		line(declared.name, map(declared))
	end
end

local function named(list)
	local names = {}
	for name in list:gmatch("[^,-]+") do
		table.insert(names, name)
	end
	return names
end

local function linked(...)
	local links = {}
	for _, word in ipairs({...}) do
		local pin, program = word:match("^(.-)=(.*)$")
		table.insert(links, {pin = pin, program = program})
	end
	return links
end

function commands.replace(path, root, list, ...)
	local object = answered("open", loader.open(path))
	answered("load", object:load(root, named(list)))
	answered("update", object:update(linked(...)))
	return object
end

function commands.pin(path, root, ...)
	answered("pin", commands.replace(path, root, ...):pin(root))
end

local command = answered("command", commands[arg[1]], "the driver has none of that name")
command(table.unpack(arg, 2))

