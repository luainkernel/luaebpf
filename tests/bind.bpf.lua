--
-- SPDX-FileCopyrightText: (c) 2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the bind case (see bind.sh).

local map      = require("bpf.map")
local xdp      = require("bpf.xdp")
local helper   = require("luaebpf.emit.helper")
local abstract = require("luaebpf.emit.abstract")
local action   = require("linux.xdp").action

local linux = helper.bind("linux", {
	jiffies = {helper = "jiffies64", takes = {}, answers = abstract.INT},
})

local FEW  <const> = 50     -- below the ticks of the second bind.sh waits, at any HZ
local MANY <const> = 100000 -- above them, and below the nanoseconds of that second

local seen = map.hash("seen", {key = "I4", value = "I8", entries = 1})

local function ticked(_)
	local since = seen[0]
	if not since then
		seen[0] = linux.jiffies()
		return action.PASS
	end
	local elapsed = linux.jiffies() - since
	if elapsed > FEW and elapsed < MANY then
		return action.DROP
	end
	return action.PASS
end

xdp.program(ticked, {name = "ticked", default = action.PASS})

