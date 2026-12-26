--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The pins of an object's maps under a root, over the maps of `luaebpf.loader`: the name each takes, the
-- ones a new object keeps from what the root pins, and the pin of the rest.
-- @module luaebpf.pins

local loader = require("luaebpf.loader")
local proto  = require("luaebpf.proto")
local stops  = require("luaebpf.emit.stops")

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

-- true where the map opened from the path is as declared, or nil and a message
-- based on map_is_reuse_compat() @ tools/lib/bpf/libbpf.c, without map_extra, which no object declares
local function matches(declared, map, path)
	local pinned, reason = map:info()
	if pinned == nil then
		return nil, string.format("couldn't read %s: %s", path, reason)
	end
	for _, name in ipairs(attributes) do
		if pinned[name] ~= declared[name] then
			return nil, string.format("map %s does not match the running one: %s is %d there and %d in the object",
				declared.name, name, pinned[name], declared[name])
		end
	end
	return true
end

-- whether the path pins the declared map, which the object then holds, or nil and a message
local function adopt(object, declared, path)
	local map <close>, unopened, errno = loader.openmap(path)
	if errno == proto.script("linux.errno").ENOENT then
		return false
	end
	if map == nil then
		return nil, unopened
	end
	local matched, mismatch = matches(declared, map, path)
	if not matched then
		return nil, mismatch
	end
	local adopted, reason = object:adopt(declared.name, map)
	if not adopted then
		return nil, string.format("couldn't adopt %s: %s", path, reason)
	end
	return true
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
	local kept = {}
	for _, map in ipairs(filter(assert(object:maps()), keeps)) do
		local adopted, err = adopt(object, map, pins.path(root, map.name))
		if adopted == nil then
			return nil, err
		end
		kept[map.name] = adopted or nil
	end
	local loaded, log = object:load()
	if not loaded then
		return nil, log
	end
	return kept
end

-- of the maps libbpf keeps for the object's own data, errors.read alone opens one, the lines
local function pinnable(map)
	return not map.internal or map.name == stops.LINES
end

-- whether pin pins the map: one the root keeps holds its pin already
local function unpinned(map, kept)
	return pinnable(map) and not kept[map.name]
end

local function pinall(maps, root, kept)
	for _, map in ipairs(filter(maps, unpinned, kept)) do
		local path = pins.path(root, map.name)
		local done, reason = map.map:pin(path)
		if not done then
			return nil, string.format("couldn't pin %s: %s", path, reason)
		end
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
	local maps, unopened = object:maps()
	if maps == nil then
		return nil, unopened
	end
	local done, err = pinall(maps, root, kept or {})
	for _, map in ipairs(maps) do
		map.map:close()
	end
	return done, err
end

return pins

