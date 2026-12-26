--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Runs a compiled program that calls no runtime, and stops it, with nothing of Lunatik. A run is the
-- pins under its root: the maps, and a link for each program it attached.
-- @module luaebpf.runner

local loader = require("luaebpf.loader")
local links  = require("luaebpf.links")
local pins   = require("luaebpf.pins")
local shell  = require("luaebpf.shell")

local runner = {}

-- a directory under a root is another run's root
local function list(root)
	local names, err = shell.read("ls -p -- " .. shell.quote(root))
	if names == nil then
		return nil, err
	end
	local found = {}
	for name in names:gmatch("[^\n]+") do
		if name:sub(-1) ~= "/" then
			table.insert(found, root .. "/" .. name)
		end
	end
	return found
end

-- the parent is not made: takedown removes the root and nothing above it
local function claim(root)
	local dir = shell.quote(root)
	local made, err = shell.read("[ -d " .. dir .. " ] || mkdir -- " .. dir)
	if made == nil then
		return nil, err
	end
	local found, unread = list(root)
	if found == nil then
		return nil, unread
	end
	-- takedown would remove every pin
	if #found > 0 then
		return nil, root .. " already holds pins"
	end
	return true
end

local function linkpins(found)
	local named = {}
	for _, pin in ipairs(found) do
		if pin:match("%-link$") then
			table.insert(named, pin)
		end
	end
	return named
end

local function each(found, act)
	for _, pin in ipairs(found) do
		local done, err = act(pin)
		if not done then
			return nil, err
		end
	end
	return true
end

local function ispin(path)
	local pin <close>, err = loader.openlink(path)
	return pin ~= nil, err
end

local function takedown(root, found)
	-- removing a link's pin alone leaves its detach to a work item, after the call has returned
	local done, err = each(linkpins(found), links.detach)
	if done then
		done, err = each(found, os.remove)
	end
	if not done then
		return nil, err
	end
	os.remove(root) -- fails where the root holds another run's
	return true
end

local function step(done, message)
	if not done then
		error(message, 0)
	end
	return done
end

-- raises, so run undoes a step an error or an interrupt ends too
local function deploy(program, root, device)
	step(program:load())
	step(pins.pin(program, root))
	local programs = step(program:programs())
	step(links.attach(programs, root, device))
end

---
-- Loads an object, pins its maps under the root and attaches its programs to the device, as
-- `luaebpf.run`.
-- @function luaebpf.runner.run
-- @tparam string object the object's path
-- @tparam string root the directory of the pins
-- @tparam string device the device's name
-- @treturn boolean|nil true
-- @treturn string the message, where the run failed and left nothing
function runner.run(object, root, device)
	local program, err = loader.open(object)
	if program == nil then
		return nil, err
	end
	local claimed, held = claim(root)
	if not claimed then
		return nil, held
	end
	local ok, message = pcall(deploy, program, root, device)
	if not ok then
		takedown(root, list(root) or {})
		return nil, message
	end
	return true
end

---
-- Detaches the programs of a run and removes its pins and its root, as `luaebpf.stop`.
-- @function luaebpf.runner.stop
-- @tparam string root the directory of the pins
-- @treturn boolean|nil true
-- @treturn string the message, where the root holds no pins or one cannot be taken down
function runner.stop(root)
	local found, err = list(root)
	if found == nil then
		return nil, err
	end
	if #found == 0 then
		return nil, root .. " has no compiled program running"
	end
	-- the root is any path the user names, whose files takedown removes: only a pin opens, a map's too
	local ok, message = each(found, ispin)
	if not ok then
		return nil, message
	end
	return takedown(root, found)
end

return runner

