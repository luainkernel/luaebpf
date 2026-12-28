--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the time case (see time.sh).

local map     = require("bpf.map")
local tc      = require("bpf.tc")
local xdp     = require("bpf.xdp")
local linux   = require("linux")
local clock   = require("linux.clock")
local verdict = require("linux.tc").action
local action  = require("linux.xdp").action

local BOUND   <const> = 5 * 1000000000 -- BOUND of time.sh, in nanoseconds
local STAMPED <const> = 4              -- KEY of stamper.lua

local denied = map.lru_hash("denied", {key = "I4", value = "I8", entries = 16})

local function isyoung(since)
	return linux.time(clock.MONOTONIC) - since < BOUND
end

-- a program that drops from its first run, which writes the entry, until the entry is as old as the bound
local function denier(key, drop, pass)
	return function(_)
		local since = denied[key]
		if not since then
			denied[key] = linux.time(clock.MONOTONIC)
			return drop
		end
		if isyoung(since) then return drop end
		return pass
	end
end

local function stamped(_)
	local since = denied[STAMPED]
	if since and isyoung(since) then return action.DROP end
	return action.PASS
end

tc.program(denier(1, verdict.SHOT, verdict.OK), {name = "tcdenier", default = verdict.OK})
xdp.program(denier(2, action.DROP, action.PASS), {name = "xdpdenier", default = action.PASS})
xdp.program(denier(3, action.DROP, action.PASS), {name = "crossed", default = action.PASS})
xdp.program(stamped, {name = "stamped", default = action.PASS})

