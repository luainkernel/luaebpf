--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- The function the vlan case runs both ways (see vlan.sh): vlantwin.bpf.lua compiles it over the
-- runtime it calls, and vlantwin.lua, that runtime, runs it over a table in the runtime's place.

local action = require("linux.tc").action

local NONE <const> = -1 -- no ID

local function reader(runtime)
	return function(skb)
		local id = skb:vlan() or NONE
		local verdict = runtime:run(id)
		if verdict then
			return verdict
		end
		return action.SHOT
	end
end

return reader

