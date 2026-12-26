--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Drives the calls of luaebpf.loader, luaebpf.links and luaebpf.pins for the relink case (see
-- relink.sh): prints what a call reads, a line per program, map or link, or what a call that refused
-- answered, and exits 1 where one refused.
--   hastcx                    exits 0 where the loader attaches tcx
--   linkinfo <pin>            the link's type, its hook and its program's id
--   misuse <pin> <map pin> <object>
--                             what each call given an object closed or of another class raises about it
--   detach <pin>              detaches the link under the pin
--   dropped <pin> <map pin> <object> <root>
--                             how many descriptors the link, the map and the programs and maps of the
--                             object, loaded over the root, hold once dropped open, and how many once
--                             the collector has run
--   chain <device> <hook>     the program's id and the link's of each program on the hook's tcx chain
--   mapinfo <pin>             the map's type, key, value, entries and flags
--   openmap <pin> <index>     what the open of the map answers where it refuses, or else what a lookup
--                             of the index does
--   programs <object>         each program's name, type and hook
--   maps <object>             each map's name, type, key, value, entries and flags, or "internal" and
--                             its name
--   adopt <object> <map pin> <name>
--                             what adopt answers of the pinned map under that name
--   replace <object> <root> [<pin>=<program>...]
--                             loads the object over the root, updates each link to its program, and says
--                             of a load or an update that left a descriptor open
--   interrupt, disrupt, withhold <object> <root> [<pin>=<program>...]
--                             replace, where a link's update does what the kernel does not on demand:
--                             the second one raises with the link updated, or the third one, the
--                             give-back of a refused second, raises before it or is refused
--   pin <object> <root> [<pin>=<program>...]
--                             replace, and then pins the maps the load created, and says of a pin that
--                             left a descriptor open
--   starved <object> <root>   loads the object over the root, and prints what programs and the pin of the
--                             maps answer once the process has no descriptor left to open

local loader = require("luaebpf.loader")
local links  = require("luaebpf.links")
local pins   = require("luaebpf.pins")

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

function commands.misuse(path, pinned, file)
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
	local kept, object = answered("read", loader.openmap(pinned)), answered("open", loader.open(file))
	raised(held.update, held, kept)
	raised(kept.info, held)
	raised(object.adopt, object, "kept", held)
	kept:close()
	raised(kept.info, kept)
	raised(kept.lookup, kept, 0)
	raised(kept.pin, kept, pinned)
	raised(object.adopt, object, "kept", kept)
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
		if declared.internal then
			line("internal", declared.name)
		else
			line(declared.name, map(declared))
		end
	end
end

function commands.adopt(path, pinned, name)
	line(answered("open", loader.open(path)):adopt(name, answered("read", loader.openmap(pinned))))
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

-- says how many descriptors the step left open to the collector
local function left(step)
	local held = descriptors()
	collectgarbage()
	local dropped = held - descriptors()
	if dropped ~= 0 then
		line("the", step, "left", dropped, "descriptors open")
	end
end

local function loaded(path, root)
	local object = answered("open", loader.open(path))
	local kept, message = pins.load(object, root)
	left("load")
	return object, answered("load", kept, message)
end

function commands.detach(path)
	answered("detach", links.detach(path))
end

-- in a call of its own, whose frame is gone when the collector runs
local function drop(pin, pinned, object)
	answered("read", loader.openlink(pin))
	answered("read", loader.openmap(pinned))
	answered("read", object:programs())
	answered("read", object:maps())
end

function commands.dropped(pin, pinned, path, root)
	local object = loaded(path, root)
	local before = descriptors()
	drop(pin, pinned, object)
	local held = descriptors() - before
	collectgarbage()
	line(held, descriptors() - before)
end

function commands.replace(path, root, ...)
	local object, kept = loaded(path, root)
	local programs = object:programs()
	local updated, message = links.update(programs, linked(...))
	left("update")
	answered("update", updated, message)
	return object, kept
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
	local object, kept = commands.replace(path, root, ...)
	collectgarbage() -- the programs replace listed, which left would count
	local pinned, message = pins.pin(object, root, kept)
	left("pin")
	answered("pin", pinned, message)
end

function commands.starved(path, root)
	local object, kept = loaded(path, root)
	local files = {}
	repeat
		local file = io.open("/dev/null")
		table.insert(files, file)
	until file == nil
	line(object:programs())
	line(pins.pin(object, root, kept))
end

local command = answered("command", commands[arg[1]], "the driver has none of that name")
command(table.unpack(arg, 2))

