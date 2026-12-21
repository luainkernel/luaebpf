--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the relink case (see relink.sh) that replaces relink.bpf.lua's program: the same
-- program, reading the same map and one relink.bpf.lua lacks, and a place to stop at, so the object
-- declares the map of the counts and the lines of its places.

local map    = require("bpf.map")
local xdp    = require("bpf.xdp")
local action = require("linux.xdp").action
local eth    = require("linux.eth")

local kept  = map.array("kept", {key = "I4", value = "I8", entries = 4})
local added = map.array("added", {key = "I4", value = "I4", entries = 2})

return xdp.program(function(ctx)
	local p = ctx:packet()
	local _ = p:getbyte(eth.HLEN)
	if kept[0] and added[0] then
		return action.PASS
	end
	return action.DROP
end, {name = "side", default = action.PASS})

