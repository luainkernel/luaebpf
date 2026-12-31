--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the untag case's refused step (see untag.sh).

local tc     = require("bpf.tc")
local action = require("linux.tc").action

local function untag(skb)
	if skb:vlan(nil) then
		return action.OK
	end
	return action.SHOT
end

return tc.program(untag, {name = "untagcheck", default = action.OK, error = action.UNSPEC})

