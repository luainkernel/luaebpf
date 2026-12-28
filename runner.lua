--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Runs a compiled program that calls no runtime, and stops it, with nothing of Lunatik. A run is the
-- pins under its root: the maps, and a link for each program it attached.
-- @module luaebpf.runner

local loader  = require("luaebpf.loader")
local links   = require("luaebpf.links")
local pins    = require("luaebpf.pins")
local refusal = require("luaebpf.refusal")
local shell   = require("luaebpf.shell")

local runner = {}

-- a directory under a root is another run's root
local function list(root)
	local names = refusal.check(shell.read("ls -p -- " .. shell.quote(root)))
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
	refusal.check(shell.read("[ -d " .. dir .. " ] || mkdir -- " .. dir))
	-- takedown would remove every pin
	if #list(root) > 0 then
		error(root .. " already holds pins", 0)
	end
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

local function takedown(root, found)
	-- removing a link's pin alone leaves its detach to a work item, after the call has returned
	for _, pin in ipairs(linkpins(found)) do
		refusal.check(links.detach(pin))
	end
	for _, pin in ipairs(found) do
		refusal.check(os.remove(pin))
	end
	os.remove(root) -- fails where the root holds another run's
	return true
end

local function deploy(program, root, device)
	refusal.check(program:load())
	refusal.check(pins.pin(program, root))
	local programs = refusal.check(program:programs())
	refusal.check(links.attach(programs, root, device))
end

local function start(object, root, device)
	local program = refusal.check(loader.open(object))
	claim(root)
	local deployed, message = pcall(deploy, program, root, device)
	if not deployed then
		-- caught, so that a takedown refused leaves the run's own message
		refusal.catch(takedown, root, refusal.catch(list, root) or {})
		error(message, 0)
	end
	return true
end

local function halt(root)
	local found = list(root)
	if #found == 0 then
		error(root .. " has no compiled program running", 0)
	end
	-- the root is any path the user names, whose files takedown removes: only a pin opens, a map's too
	for _, pin in ipairs(found) do
		refusal.check(loader.openlink(pin)):close()
	end
	return takedown(root, found)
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
	return refusal.catch(start, object, root, device)
end

---
-- Detaches the programs of a run and removes its pins and its root, as `luaebpf.stop`.
-- @function luaebpf.runner.stop
-- @tparam string root the directory of the pins
-- @treturn boolean|nil true
-- @treturn string the message, where the root holds no pins or one cannot be taken down
function runner.stop(root)
	return refusal.catch(halt, root)
end

return runner

