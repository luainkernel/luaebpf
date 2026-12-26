--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Attaches a loaded object's programs to a device, gives links new programs and detaches a link by its
-- pin, over the links and the programs of `luaebpf.loader`: the name of each link's pin, each program's
-- place on its hook's chain, and the order of an update and its undo.
-- @module luaebpf.links

local loader = require("luaebpf.loader")

-- bpffs refuses a dot in a name (bpf_lookup), and a map's name is a C identifier, so a hyphen tells a
-- link's pin from a map's; a program's name holds no hyphen, so the first one ends it
local PIN <const> = "%s/%s-%s-link"

local links = {}

-- the verb a refusal of each method takes in its message
local verbs = {info = "read", detach = "detach", program = "open", update = "update"}

local function ask(link, pin, method, ...)
	local answer, reason = link[method](link, ...)
	if answer == nil then
		return nil, string.format("couldn't %s %s: %s", verbs[method], pin, reason)
	end
	return answer
end

local function call(pin, method)
	local link <close>, err = loader.openlink(pin)
	if link == nil then
		return nil, err
	end
	return ask(link, pin, method)
end

-- links the program and answers its link's id
local function link(program, hook, root, device, place)
	local spelled = device:gsub("%.", "%%") -- no device's final name holds a % (__dev_alloc_name)
	local pin = PIN:format(root, program.name, spelled)
	local linked, refusal = loader.link(program.program, hook, device, pin, place.where, place.relative)
	if not linked then
		return nil, (refusal:gsub("^(couldn't %a+) program %d+", "%1 " .. program.name))
	end
	local info, unread = call(pin, "info")
	return info and info.id, unread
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
-- @tparam[opt] integer relative the id of the link `where` names; without it, first or last
-- @treturn boolean|nil true
-- @treturn string the message, `link`'s with the program's name in place of its id
function links.attach(programs, root, device, where, relative)
	local first = {where = where, relative = relative}
	local places = {}
	for _, program in ipairs(programs) do
		local hook = program.hook or program.type
		local id, message = link(program, hook, root, device, places[hook] or first)
		if id == nil then
			return nil, message
		end
		places[hook] = program.hook and {where = "after", relative = id} -- an XDP program takes no place
	end
	return true
end

---
-- Detaches the link under the pin in the call, though another pin holds it. The pin stays.
-- @function luaebpf.links.detach
-- @tparam string pin the link's pin
-- @treturn boolean|nil true
-- @treturn string the message
function links.detach(pin)
	return call(pin, "detach")
end

local closing = {}

function closing:__close()
	for _, object in ipairs(self) do
		object:close()
	end
end

-- each link's pin and its new program; a name the programs lack is refused before any pin opens
local function resolve(programs, list)
	local named = {}
	for _, program in ipairs(programs) do
		named[program.name] = program.program
	end
	local swaps = {}
	for _, entry in ipairs(list) do
		local new = named[entry.program]
		if new == nil then
			return nil, "the object has no " .. entry.program
		end
		table.insert(swaps, {pin = entry.pin, new = new})
	end
	return swaps
end

-- opens each link and the program it runs, which stays loaded to be given back
local function open(swaps, opened)
	for _, swap in ipairs(swaps) do
		local link, err = loader.openlink(swap.pin)
		if link == nil then
			return nil, err
		end
		table.insert(opened, link)
		local old, refusal = ask(link, swap.pin, "program")
		if old == nil then
			return nil, refusal
		end
		table.insert(opened, old)
		swap.link, swap.old = link, old
	end
	return true
end

local function forward(swaps, taken)
	for _, swap in ipairs(swaps) do
		table.insert(taken, swap) -- before the call: an interrupt raises as it returns, with the link updated
		local updated, refusal = ask(swap.link, swap.pin, "update", swap.new)
		if not updated then
			table.remove(taken)
			error(refusal, 0)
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
	local swaps, lacking = resolve(programs, list)
	if swaps == nil then
		return nil, lacking
	end
	local opened <close> = setmetatable({}, closing)
	local held, unopened = open(swaps, opened)
	if not held then
		return nil, unopened
	end
	local taken = {}
	local updated, message = pcall(forward, swaps, taken)
	if updated then
		return true
	end
	-- an interrupt, which lua raises once, can end this pass, and a program given back twice changes nothing
	local undone, kept = pcall(back, taken)
	return nil, tostring(message) .. (undone and kept or back(taken))
end

return links

