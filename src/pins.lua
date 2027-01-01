--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The pins of an object's maps under a root, over the maps of `luaebpf.loader`: the name each takes, the
-- ones a new object keeps from what the root pins, and the pin of the rest.
-- @module luaebpf.pins

local refusal = require("luaebpf.refusal")
local stops   = require("luaebpf.emit.stops")

-- what a pinned map and its declaration agree on, or the first that differs is refused by its name
local attributes = {"type", "key", "value", "entries", "flags"}

local pins = {}

---
-- The pin a map takes under a root: its name, but for the map of the lines, whose name holds the dots
-- bpffs refuses (bpf_lookup) and which is pinned beside the counts as `luaebpf_errors-lines`, a name no
-- map of a program file takes.
-- @function luaebpf.pins.path
-- @tparam string root the directory of the pins
-- @tparam string name the map's name, as the loader's `maps` answers it
-- @treturn string
function pins.path(root, name)
	return root .. "/" .. (name == stops.LINES and stops.ERRORS .. "-lines" or name)
end

-- based on map_is_reuse_compat() @ tools/lib/bpf/libbpf.c, without map_extra, which no object declares
local function compare(declared, map, path)
	local pinned = refusal.ask(map, path, "info")
	for _, name in ipairs(attributes) do
		if pinned[name] ~= declared[name] then
			error(string.format("map %s does not match the running one: %s is %d there and %d in the object",
				declared.name, name, pinned[name], declared[name]), 0)
		end
	end
end

-- whether the path pins the declared map, which the object then holds
local function adopt(object, declared, path)
	local map <close> = refusal.openmap(path)
	if map == nil then
		return false
	end
	compare(declared, map, path)
	return refusal.ask(object, path, "adopt", declared.name, map)
end

local function filter(maps, test, ...)
	local held = {}
	for _, map in ipairs(maps) do
		if test(map, ...) then
			table.insert(held, map)
		end
	end
	return held
end

-- whether an object takes the map from its pin: the counts and the lines there are of another's places
local function keeps(map)
	return not map.internal and map.name ~= stops.ERRORS
end

local function loadover(object, root)
	local kept = {}
	for _, map in ipairs(filter(refusal.check(object:maps()), keeps)) do
		kept[map.name] = adopt(object, map, pins.path(root, map.name)) or nil
	end
	refusal.check(object:load())
	return kept
end

---
-- Loads an object over the maps the root pins: each map its program file declares is adopted from its
-- pin, entries and all, and one the root does not pin is created. It pins nothing and removes no pin, so
-- the root is the same after it, loaded or refused; `pin` pins what the load created.
-- @function luaebpf.pins.load
-- @tparam luaebpf.loader object the object, as the loader's `open` answers it
-- @tparam string root the directory of the pins
-- @treturn table|nil the maps it kept, `{[<name>] = true}`, for `pin`
-- @treturn string the message, the verifier's log and `map <name> does not match the running one:
--   <attribute> is <n> there and <n> in the object` among them, the attribute one of `map:info`'s
function pins.load(object, root)
	return refusal.catch(loadover, object, root)
end

-- of the maps libbpf keeps for the object's own data, errors.read alone opens one, the lines
local function pinnable(map)
	return not map.internal or map.name == stops.LINES
end

-- whether pin pins the map: one the root keeps holds its pin already
local function unpinned(map, kept)
	return pinnable(map) and not kept[map.name]
end

local closing = {}

function closing:__close()
	for _, map in ipairs(self) do
		map.map:close()
	end
end

local function pinall(object, root, kept)
	local maps <close> = setmetatable(refusal.check(object:maps()), closing)
	for _, map in ipairs(filter(maps, unpinned, kept or {})) do
		local path = pins.path(root, map.name)
		refusal.ask(map.map, path, "pin", path)
	end
	return true
end

---
-- Pins the maps of a loaded object under the root, each at its `path`: the ones its program file
-- declares, the counts and the lines of its places. A refusal ends the call and leaves the maps before
-- it pinned.
-- @function luaebpf.pins.pin
-- @tparam luaebpf.loader object the loaded object
-- @tparam string root the directory of the pins, which exists
-- @tparam[opt] table kept the maps `load` answered, whose pins the root holds already
-- @treturn boolean|nil true
-- @treturn string the message, `couldn't pin <path>: File exists` where the root pins one it does not keep
function pins.pin(object, root, kept)
	return refusal.catch(pinall, object, root, kept)
end

return pins

