--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Attaches a loaded object's programs to a device and detaches a link by its pin, over the links and
-- the programs of `luaebpf.loader`: the name of each link's pin and each program's place on its hook's
-- chain.
-- @module luaebpf.links

local loader = require("luaebpf.loader")

-- bpffs refuses a dot in a name (bpf_lookup), and a map's name is a C identifier, so a hyphen tells a
-- link's pin from a map's; a program's name holds no hyphen, so the first one ends it
local PIN <const> = "%s/%s-%s-link"

local links = {}

-- the verb a refusal of each method takes in its message
local verbs = {info = "read", detach = "detach"}

-- what the method answers of the link under the pin, opened and closed in the call
local function call(pin, method)
	local link <close>, err = loader.openlink(pin)
	if link == nil then
		return nil, err
	end
	local answer, reason = link[method](link)
	if answer == nil then
		return nil, ("couldn't %s %s: %s"):format(verbs[method], pin, reason)
	end
	return answer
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

return links

