--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Drives the calls of luaebpf.loader and luaebpf.links for the relink case (see relink.sh): prints what
-- a call reads, a line per program, map or link, or what a call that refused answered, and exits 1 where
-- one refused.
--   hastcx                    exits 0 where the loader attaches tcx
--   linkinfo <pin>            the link's type, its hook and its program's id
--   misuse <pin> <map pin>    what each call given an object closed or of another class raises about it
--   detach <pin>              detaches the link under the pin
--   dropped <pin> <map pin> <object> <root> <names>
--                             how many descriptors the link, the map and the programs of the object,
--                             loaded with the names, hold once dropped open, and how many once the
--                             collector has run
--   chain <device> <hook>     the program's id and the link's of each program on the hook's tcx chain
--   mapinfo <pin>             the map's type, key, value, entries and flags
--   openmap <pin> <index>     what the open of the map answers where it refuses, or else what a lookup
--                             of the index does
--   programs <object>         each program's name, type and hook
--   maps <object>             each declared map's name, type, key, value, entries and flags
--   replace <object> <root> <names> [<pin>=<program>...]
--                             loads the object with the names, a comma-separated list or "-" for
--                             none, updates each link to its program, and says of an update that left
--                             a descriptor open
--   interrupt, disrupt, withhold <object> <root> <names> [<pin>=<program>...]
--                             replace, where a link's update does what the kernel does not on demand:
--                             the second one raises with the link updated, or the third one, the
--                             give-back of a refused second, raises before it or is refused
--   pin <object> <root> <names> [<pin>=<program>...]
--                             replace, and then pins the maps the load created
--   starved <object> <root> <names>
--                             loads the object with the names, and prints what programs answers once
--                             the process has no descriptor left to open

local loader = require("luaebpf.loader")
local links  = require("luaebpf.links")

collectgarbage("stop") -- so what a call leaves open stays open until the driver collects

local commands = {}

local link   = debug.getregistry()["luaebpf.loader.link"]
local update = link.update

-- what stands in for the update of that number
local standins = {}
local updates  = 0

function link:update(program)
	updates = updates + 1
	return (standins[updates] or update)(self, program)
end

local function interrupted(held, program)
	update(held, program)
	error("interrupted!", 0)
end

local function disrupted()
	error("interrupted!", 0)
end

local function refused()
	return nil, "Device or resource busy"
end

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
	local info = answered("read", answered("read", loader.openlink(path)):info())
	line(info.type, info.hook, info.program)
end

local function raised(call, ...)
	local ok, message = pcall(call, ...)
	line(ok and "nothing" or message:match("%((.*)%)$"))
end

function commands.misuse(path, pinned)
	local held, closed = answered("read", loader.openlink(path)), answered("read", loader.openlink(path))
	local program = answered("read", held:program())
	closed:close()
	closed:close()
	raised(closed.info, closed)
	raised(loader.link, held)
	raised(loader.link, held:info().program)
	raised(held.close, program)
	raised(held.update, held, held)
	program:close()
	raised(held.update, held, program)
	raised(loader.link, program)
	local map = answered("read", loader.openmap(pinned))
	raised(held.update, held, map)
	raised(map.info, held)
	map:close()
	raised(map.info, map)
	raised(map.lookup, map, 0)
end

function commands.chain(device, hook)
	for _, held in ipairs(answered("read", loader.chain(device, hook))) do
		line(held.program, held.link)
	end
end

function commands.mapinfo(path)
	line(map(answered("read", answered("read", loader.openmap(path)):info())))
end

function commands.openmap(path, index)
	local held, message, errno = loader.openmap(path)
	if held == nil then
		line(held, message, errno)
	else
		line(held:lookup(math.tointeger(index)))
	end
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
	local list = {}
	for _, word in ipairs({...}) do
		local pin, program = word:match("^(.-)=(.*)$")
		table.insert(list, {pin = pin, program = program})
	end
	return list
end

-- how many links, programs and maps this process holds open: the pipe of the read is no such descriptor
local function descriptors()
	local listing <close> = io.popen("ls -l /proc/$PPID/fd | grep -c bpf")
	return listing:read("n")
end

function commands.detach(path)
	answered("detach", links.detach(path))
end

-- in a call of its own, whose frame is gone when the collector runs
local function drop(pin, pinned, object)
	answered("read", loader.openlink(pin))
	answered("read", loader.openmap(pinned))
	answered("read", object:programs())
end

function commands.dropped(pin, pinned, path, root, list)
	local object = answered("open", loader.open(path))
	answered("load", object:load(root, named(list)))
	local before = descriptors()
	drop(pin, pinned, object)
	local held = descriptors() - before
	collectgarbage()
	line(held, descriptors() - before)
end

function commands.replace(path, root, list, ...)
	local object = answered("open", loader.open(path))
	answered("load", object:load(root, named(list)))
	local programs, before = object:programs(), descriptors()
	local updated, message = links.update(programs, linked(...))
	local left = descriptors() - before
	if left ~= 0 then
		line("the update left", left, "descriptors open")
	end
	answered("update", updated, message)
	return object
end

function commands.interrupt(...)
	standins[2] = interrupted
	commands.replace(...)
end

function commands.disrupt(...)
	standins[3] = disrupted
	commands.replace(...)
end

function commands.withhold(...)
	standins[3] = refused
	commands.replace(...)
end

function commands.pin(path, root, ...)
	answered("pin", commands.replace(path, root, ...):pin(root))
end

function commands.starved(path, root, list)
	local object = answered("open", loader.open(path))
	answered("load", object:load(root, named(list)))
	local files = {}
	repeat
		local file = io.open("/dev/null")
		table.insert(files, file)
	until file == nil
	line(object:programs())
end

local command = answered("command", commands[arg[1]], "the driver has none of that name")
command(table.unpack(arg, 2))

