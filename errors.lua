--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Reads back the errors a compiled program counted, from the maps the run of it pinned under its
-- root: `luaebpf_errors`, a `u64` per place and CPU, and `luaebpf_errors-lines`, the line
-- of each place, one after another in the order of their entries, each ending in a NUL.
-- @module luaebpf.errors

local loader = require("luaebpf.loader")
local emit   = require("luaebpf.emit")
local proto  = require("luaebpf.proto")

local COUNTS <const> = "%s/" .. emit.ERRORS
local LINES  <const> = COUNTS .. "-lines" -- the name luaebpf.loader pins the map of the lines under
local PLACE  <const> = "^(.*):(%d+): (.*)$" -- no reason the compiler writes holds a colon, digits and ": "

local errors = {}

-- what the map holds at the index, or nil and a message naming the pin it was opened from
local function entry(map, path, index)
	local value, reason = map:lookup(index)
	if value == nil then
		return nil, string.format("couldn't read %s: %s", path, reason)
	end
	return value
end

-- the line of each place, in the order of their entries
local function lines(path)
	local map <close>, unopened = loader.openmap(path)
	if map == nil then
		return nil, unopened
	end
	local bytes, err = entry(map, path, 0)
	if bytes == nil then
		return nil, err
	end
	local found = {}
	for line in bytes:gmatch("([^\0]*)\0") do
		table.insert(found, line)
	end
	return found
end

-- the count of the place at the index, summed over the entries of the CPUs
local function count(map, path, index)
	local values, err = entry(map, path, index)
	if values == nil then
		return nil, err
	end
	local sum = 0
	for _, value in ipairs(values) do
		sum = sum + string.unpack("I8", value)
	end
	return sum
end

-- a place's line, `<file>:<line>: <reason>`, as the table the report reads
local function place(line, n)
	local file, number, reason = line:match(PLACE)
	return {file = file, line = math.tointeger(number), reason = reason, count = n}
end

-- the place of each line with its count, or nil and a message naming the pin the counts were opened from
local function counted(found, counts, path)
	local places = {}
	for index, line in ipairs(found) do
		local total, failed = count(counts, path, index - 1)
		if total == nil then
			return nil, failed
		end
		table.insert(places, place(line, total))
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
	local path = COUNTS:format(root)
	local counts <close>, unopened, errno = loader.openmap(path)
	-- read here, not as the module loads: a compile loads it too, and reads no errno
	if errno == proto.script("linux.errno").ENOENT then
		return {} -- an object whose program stops nowhere declares no map to count in
	end
	if counts == nil then
		return nil, unopened
	end
	local found, err = lines(LINES:format(root))
	if found == nil then
		return nil, err
	end
	return counted(found, counts, path)
end

return errors

