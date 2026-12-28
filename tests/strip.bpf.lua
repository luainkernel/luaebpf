--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the strip case (see strip.sh).

local xdp     = require("bpf.xdp")
local action  = require("linux.xdp").action
local eth     = require("linux.eth")
local divider = require("tests_luaebpf.divider")

xdp.program(function(ctx)
	local packet = ctx:packet()
	local _ = packet:getbyte(eth.HLEN)
	return action.PASS
end, {name = "past", default = action.PASS})

xdp.program(function(ctx)
	local packet = ctx:packet()
	local parts = packet:getbyte(eth.HLEN - 1) -- 0 in the frame of the case
	local _ = divider.share(parts)
	return action.PASS
end, {name = "zero", default = action.PASS})

