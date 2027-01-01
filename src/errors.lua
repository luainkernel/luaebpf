--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Reads back the errors a compiled program counted, from the maps the run of it pinned under its
-- root: `luaebpf_errors`, a `u64` per place and CPU, and `luaebpf_errors-lines`, the line
-- of each place, one after another in the order of their entries, each ending in a NUL.
-- @module luaebpf.errors

local loader  = require("luaebpf.loader")
local pins    = require("luaebpf.pins")
local refusal = require("luaebpf.refusal")
local stops   = require("luaebpf.emit.stops")

local PLACE  <const> = "^(.*):(%d+): (.*)$" -- no reason the compiler writes holds a colon, digits and ": "

local errors = {}

-- the line of each place, in the order of their entries
local function lines(path)
	local map <close> = refusal.check(loader.openmap(path))
	local found = {}
	for line in refusal.ask(map, path, "lookup", 0):gmatch("([^\0]*)\0") do
		table.insert(found, line)
	end
	return found
end

-- the count of the place at the index, summed over the entries of the CPUs
local function count(map, path, index)
	local sum = 0
	for _, value in ipairs(refusal.ask(map, path, "lookup", index)) do
		sum = sum + string.unpack("I8", value)
	end
	return sum
end

-- a place's line, `<file>:<line>: <reason>`, as the table the report reads
local function place(line, n)
	local file, number, reason = line:match(PLACE)
	return {file = file, line = math.tointeger(number), reason = reason, count = n}
end

local function readplaces(root)
	local path = pins.path(root, stops.ERRORS)
	local counts <close> = refusal.openmap(path)
	if counts == nil then
		return {} -- an object whose program stops nowhere declares no map to count in
	end
	local places = {}
	for index, line in ipairs(lines(pins.path(root, stops.LINES))) do
		table.insert(places, place(line, count(counts, path, index - 1)))
	end
	return places
end

---
-- Reads back the errors of the program whose maps are pinned under `root`, as `luaebpf.errors`.
-- @function luaebpf.errors.read
-- @tparam string root the directory the program's maps are pinned in
-- @treturn table|nil a table per place, `{file, line, reason, count}`, in the order of their entries
-- @treturn string the message, where a pin cannot be read
function errors.read(root)
	return refusal.catch(readplaces, root)
end

return errors

