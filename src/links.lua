--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Attaches a loaded object's programs to a device, puts a run on more devices or takes it off some, gives
-- links new programs and detaches them, over the links and the programs of `luaebpf.loader`. A run is the
-- pins under its root, and the name of a link's pin says the program and the device.
-- @module luaebpf.links

local loader  = require("luaebpf.loader")
local shell   = require("crater.shell")
local refusal = require("luaebpf.refusal")

-- bpffs refuses a dot in a name (bpf_lookup), and a map's name is a C identifier, so a hyphen tells a
-- link's pin from a map's; a program's name holds no hyphen, so the first one ends it
local PIN <const> = "%s/%s-%s-link"

local links = {}

local function call(pin, method)
	local link <close> = refusal.check(loader.openlink(pin))
	return refusal.ask(link, pin, method)
end

local closing = {}

function closing:__close()
	for _, object in ipairs(self) do
		object:close()
	end
end

-- a directory under a root is another run's root
local function list(root)
	local dir = shell.quote(root)
	local passed, reason = shell.read("[ ! -f " .. dir .. " ]") -- ls prints a pin's own path
	refusal.check(passed, reason ~= "" and reason or root .. " is no directory") -- a false test prints nothing
	local names = refusal.check(shell.read("ls -p -- " .. dir))
	local found = {}
	for name in names:gmatch("[^\n]+") do
		if name:sub(-1) ~= "/" then
			table.insert(found, root .. "/" .. name)
		end
	end
	return found
end

---
-- Lists the pins under a root, its maps' and its links', and none of a root under it.
-- @function luaebpf.links.pins
-- @tparam string root the directory of the pins
-- @treturn table|nil the path of each pin
-- @treturn string the message, where the root cannot be read: `<root> is no directory` for a pin's path
function links.pins(root)
	return refusal.catch(list, root)
end

local function linkpins(root)
	local named = {}
	for _, pin in ipairs(list(root)) do
		if pin:match("%-link$") then
			table.insert(named, pin)
		end
	end
	return named
end

local function holdings(root)
	local held = {}
	for _, pin in ipairs(linkpins(root)) do
		local spelled = pin:match("/[^/-]+%-([^/]+)%-link$") -- nil for `<program>-link`, which names no device
		if spelled then
			local device = spelled:gsub("%%", ".")
			held[device] = held[device] or {}
			table.insert(held[device], pin)
		end
	end
	return held
end

---
-- Reads the devices a run holds from the names of its links' pins, one that has left the host among them.
-- @function luaebpf.links.devices
-- @tparam string root the directory of the pins
-- @treturn table|nil the pins of each device's links, `{[<device>] = {<pin>, ...}}`, empty for a run on none
-- @treturn string the message, where the root cannot be read
function links.devices(root)
	return refusal.catch(holdings, root)
end

local function link(program, hook, root, device, place)
	local spelled = device:gsub("%.", "%%") -- no device's final name holds a % (__dev_alloc_name)
	local pin = PIN:format(root, program.name, spelled)
	local linked, reason = loader.link(program.program, hook, device, pin, place.where, place.relative)
	if not linked then
		error((reason:gsub("^(couldn't %a+) program %d+", "%1 " .. program.name)), 0)
	end
	return call(pin, "info").id
end

-- the id of the link to go beside: relative itself, or one of the run whose root it is
local function neighbor(program, device, where, relative)
	if type(relative) ~= "string" then
		return relative
	end
	local ids = {}
	for _, pin in ipairs(holdings(relative)[device] or {}) do
		ids[call(pin, "info").id] = true
	end
	local found
	for _, entry in ipairs(refusal.check(loader.chain(device, program.hook))) do
		if ids[entry.link] and not (found and where == "before") then
			found = entry.link
		end
	end
	return refusal.check(found, string.format("couldn't attach %s: %s has no program at %s's tcx %s",
		program.name, relative, device, program.hook))
end

local function attachall(programs, root, device, where, relative)
	local places = {}
	for _, program in ipairs(programs) do
		local hook = program.hook or program.type
		local place = places[hook] or
			{where = where, relative = program.hook and neighbor(program, device, where, relative)}
		local id = link(program, hook, root, device, place)
		places[hook] = program.hook and {where = "after", relative = id} -- an XDP program takes no place
	end
	return true
end

---
-- Links each program to the device, in the list's order, and pins the link under the root as
-- `<program>-<device>-link`, a dot of the device's name spelled `%`. The first TC program of a hook
-- takes the place `where` names on the hook's chain, and each later one goes right after the link
-- before it. A failure ends the call and leaves the programs before it attached, each link under its
-- pin.
-- @function luaebpf.links.attach
-- @tparam table programs `{name = <name>, program = <program>, type = <"xdp" or "tcx">, hook =
--   <"ingress" or "egress">}` for each, as `programs` answers them for a loaded object
-- @tparam string root the directory of the pins
-- @tparam string device the device's name
-- @tparam[opt] string where `"before"` or `"after"`; without it, every program attaches last
-- @tparam[opt] integer|string relative the id of the link `where` names, or the root of another run,
--   whose first program on the hook's chain `"before"` names and whose last `"after"`; without it, first
--   or last
-- @treturn boolean|nil true
-- @treturn string the message, `link`'s with the program's name in place of its id, or `couldn't attach
--   <program>: <relative> has no program at <device>'s tcx <hook>`
function links.attach(programs, root, device, where, relative)
	return refusal.catch(attachall, programs, root, device, where, relative)
end

---
-- Detaches the link under the pin in the call, though another pin holds it. The pin stays.
-- @function luaebpf.links.detach
-- @tparam string pin the link's pin
-- @treturn boolean|nil true
-- @treturn string the message
function links.detach(pin)
	return refusal.catch(call, pin, "detach")
end

local function detachpins(root)
	for _, pin in ipairs(linkpins(root)) do
		call(pin, "detach")
	end
	return true
end

---
-- Detaches every link of a run in the call, though other pins hold them. The pins stay.
-- @function luaebpf.links.detachall
-- @tparam string root the directory of the pins
-- @treturn boolean|nil true
-- @treturn string the message of the first link refused, which ends the call
function links.detachall(root)
	return refusal.catch(detachpins, root)
end

local function standing(root)
	local held = holdings(root)
	if next(held) == nil then
		error(root .. " runs on no device", 0)
	end
	return held
end

local function release(root, devices)
	local held = holdings(root)
	for _, device in ipairs(devices) do
		for _, pin in ipairs(held[device] or {}) do
			call(pin, "detach") -- removing the pin alone leaves the detach to a work item
			refusal.check(os.remove(pin))
		end
	end
	return true
end

-- the programs of the device that holds the most: an attach cut short leaves one with fewer
local function running(held, opened)
	local fullest = {}
	for _, found in pairs(held) do
		fullest = #found > #fullest and found or fullest
	end
	local programs = {}
	for _, pin in ipairs(fullest) do
		local program = call(pin, "info")
		program.name = pin:match("/([^/-]+)[^/]*$")
		program.program = call(pin, "program")
		table.insert(opened, program.program)
		table.insert(programs, program)
	end
	-- by the links' ids, which rise in the order they were attached in, where the pins list by name
	table.sort(programs, function(one, other) return one.id < other.id end)
	return programs
end

local function attacheach(programs, root, devices, where, relative)
	for _, device in ipairs(devices) do
		attachall(programs, root, device, where, relative)
	end
end

local function spread(root, devices, where, relative)
	local held = standing(root)
	for _, device in ipairs(devices) do
		if held[device] then
			error(root .. " already runs on " .. device, 0)
		end
	end
	local opened <close> = setmetatable({}, closing)
	local programs = running(held, opened)
	local attached, message = pcall(attacheach, programs, root, devices, where, relative)
	if not attached then
		refusal.catch(release, root, devices) -- caught, so that the attach's own message stays
		error(message, 0)
	end
	return true
end

---
-- Puts the programs a run holds on more devices, all of them or none: the ones its links run, over its
-- maps. It takes `CAP_SYS_ADMIN`, as `link:program` does.
-- @function luaebpf.links.extend
-- @tparam string root the directory of the run's pins
-- @tparam table devices the names of the devices
-- @tparam[opt] string where the place on each device, as `attach` takes it
-- @tparam[opt] integer|string relative as `attach` takes it
-- @treturn boolean|nil true
-- @treturn string the message, `attach`'s, `<root> already runs on <device>` and `<root> runs on no device`
--   among them
-- @usage
-- assert(luaebpf.run("noudp.bpf.o", "/sys/fs/bpf/noudp", "eth0"))
-- assert(links.extend("/sys/fs/bpf/noudp", {"eth1", "eth2"}))
-- assert(links.leave("/sys/fs/bpf/noudp", {"eth0"}))
function links.extend(root, devices, where, relative)
	return refusal.catch(spread, root, devices, where, relative)
end

local function withdraw(root, devices)
	local held = standing(root)
	for _, device in ipairs(devices) do
		if not held[device] then
			error(root .. " does not run on " .. device, 0)
		end
		held[device] = nil
	end
	if next(held) == nil then
		error(root .. " would run on no device", 0)
	end
	return release(root, devices)
end

---
-- Takes a run off some of its devices: detaches their links and removes the pins. A device the run does
-- not hold, or a list of all the devices it holds, is refused before any link is detached.
-- @function luaebpf.links.leave
-- @tparam string root the directory of the run's pins
-- @tparam table devices the names of the devices, one that has left the host too
-- @treturn boolean|nil true
-- @treturn string the message, `<root> does not run on <device>`, `<root> runs on no device` and, where
--   the devices are all the run holds, `<root> would run on no device` among them
function links.leave(root, devices)
	return refusal.catch(withdraw, root, devices)
end

-- each link's pin and its new program; a name the programs lack is refused before any pin opens
local function resolve(programs, list)
	local named = {}
	for _, program in ipairs(programs) do
		named[program.name] = program.program
	end
	local swaps = {}
	for _, entry in ipairs(list) do
		local new = refusal.check(named[entry.program], "the object has no " .. entry.program)
		table.insert(swaps, {pin = entry.pin, new = new})
	end
	return swaps
end

-- opens each link and the program it runs, which stays loaded to be given back
local function open(swaps, opened)
	for _, swap in ipairs(swaps) do
		local link = refusal.check(loader.openlink(swap.pin))
		table.insert(opened, link)
		local old = refusal.ask(link, swap.pin, "program")
		table.insert(opened, old)
		swap.link, swap.old = link, old
	end
end

local function forward(swaps, taken)
	for _, swap in ipairs(swaps) do
		table.insert(taken, swap) -- before the call: an interrupt raises as it returns, with the link updated
		local updated, reason = swap.link:update(swap.new)
		if not updated then
			table.remove(taken)
			error(refusal.word(swap.pin, "update", reason), 0)
		end
	end
end

-- gives the old programs back, the last first, and answers each link that kept its new one, as the message ends
local function back(taken)
	local kept = ""
	for i = #taken, 1, -1 do
		local swap = taken[i]
		local given, reason = swap.link:update(swap.old)
		if not given then
			kept = string.format("%s, and %s keeps the new program: %s", kept, swap.pin, reason)
		end
	end
	return kept
end

local function relink(programs, list)
	local swaps = resolve(programs, list)
	local opened <close> = setmetatable({}, closing)
	open(swaps, opened)
	local taken = {}
	local updated, message = pcall(forward, swaps, taken)
	if updated then
		return true
	end
	-- an interrupt, which lua raises once, can end this pass, and a program given back twice changes nothing
	local undone, kept = pcall(back, taken)
	error(tostring(message) .. (undone and kept or back(taken)), 0)
end

---
-- Gives each link its new program in place, in the list's order: all of them, or none. Every pin is
-- opened, and the program each link runs held, before the first link is updated; where the kernel
-- refuses one, or an error or an interrupt ends the pass, the links updated take their old programs
-- back, the last first. It takes `CAP_SYS_ADMIN`, as `link:program` does.
-- @function luaebpf.links.update
-- @tparam table programs the programs of a loaded object, as `programs` answers them
-- @tparam table list `{pin = <a link's pin>, program = <the name of a program>}` for each link
-- @treturn boolean|nil true
-- @treturn string the message, `the object has no <name>` and `couldn't update <pin>: <reason>` among
--   them, the last followed by `, and <pin> keeps the new program: <reason>` for each link the kernel
--   does not give its old program back
function links.update(programs, list)
	return refusal.catch(relink, programs, list)
end

return links

