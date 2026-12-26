--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Attaches a loaded object's programs to a device, over the `link` of `luaebpf.loader`: the name of
-- each link's pin and each program's place on its hook's chain.
-- @module luaebpf.links

local loader = require("luaebpf.loader")

-- bpffs refuses a dot in a name (bpf_lookup), and a map's name is a C identifier, so a hyphen tells a
-- link's pin from a map's; a program's name holds no hyphen, so the first one ends it
local PIN <const> = "%s/%s-%s-link"

local links = {}

---
-- Links each program to the device, in the list's order, and pins the link under the root as
-- `<program>-<device>-link`, a dot of the device's name spelled `%`. The first TC program of a hook
-- takes the place `where` names on the hook's chain, and each later one goes right after the link
-- before it. A failure ends the call and leaves the programs before it attached, each link under its
-- pin. It takes `CAP_SYS_ADMIN`, as `link` does.
-- @function luaebpf.links.attach
-- @tparam table programs `{name = <name>, id = <id>, type = <"xdp" or "tcx">, hook = <"ingress" or
--   "egress">}` for each, as `programs` answers them for a loaded object
-- @tparam string root the directory of the pins
-- @tparam string device the device's name
-- @tparam[opt] string where `"before"` or `"after"`; without it, every program attaches last
-- @tparam[opt] integer relative the id of the link `where` names; without it, first or last
-- @treturn boolean|nil true
-- @treturn string the message, `link`'s with the program's name in place of its id
function links.attach(programs, root, device, where, relative)
	local spelled = device:gsub("%.", "%%") -- no device's final name holds a % (__dev_alloc_name)
	local last = {}
	for _, program in ipairs(programs) do
		local hook = program.hook or program.type
		local pin = PIN:format(root, program.name, spelled)
		-- programs each put first, or each after one link, run in the reverse of the list's order
		local previous = last[hook]
		local linked, refusal = loader.link(program.id, hook, device, pin, previous and "after" or where,
			previous or relative)
		if not linked then
			return nil, (refusal:gsub("^(couldn't %a+) program %d+", "%1 " .. program.name))
		end
		local id, unread = loader.linkid(pin)
		if id == nil then
			return nil, unread
		end
		last[hook] = program.hook and id -- an XDP program takes no place
	end
	return true
end

return links

