--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Reads the time in a compiled function.
--
-- The compile-time twin of the kernel's `linux`, which holds `time` alone. A kernel script the body
-- requires that itself requires `linux` gets this twin.
-- @module linux
-- @usage
-- local map    = require("bpf.map")
-- local tc     = require("bpf.tc")
-- local linux  = require("linux")
-- local clock  = require("linux.clock")
-- local action = require("linux.tc").action
--
-- local BOUND <const> = 120 * 1000000000 -- two minutes, in nanoseconds
--
-- -- the time of each flow's verdict, which a kernel script writes
-- local denied = map.lru_hash("denied", {key = "I4", value = "I8", entries = 65536})
--
-- return tc.program(function(skb)
--     local since = denied[skb:hash()]
--     if since and linux.time(clock.MONOTONIC) - since < BOUND then
--         return action.SHOT
--     end
--     return action.OK
-- end, {default = action.OK})

local helper   = require("luaebpf.emit.helper")
local abstract = require("luaebpf.emit.abstract")

return helper.bind("linux", {
	---
	-- Reads the monotonic clock, in a compiled function: the nanoseconds since the host booted, less the
	-- time it was suspended. No change of the host's date moves it.
	--
	-- It is the clock of the kernel's `linux.time(clock.MONOTONIC)`, one for every CPU, so a time a program
	-- or a kernel script keeps in a map compares with one any other reads. Two reads close to each other,
	-- on two CPUs, may give the later one the lower time.
	-- @function linux.time
	-- @tparam integer clock `linux.clock.MONOTONIC`
	-- @treturn integer the time in nanoseconds
	-- @raise `<file>:<line>: linux.time reads linux.clock.MONOTONIC here, and no other clock`, for a call
	--   with no argument too, and `<file>:<line>: linux.time is called in a compiled function, not in the
	--   body`
	time = {helper = "ktime_get_ns", takes = {"linux.clock.MONOTONIC"}, answers = abstract.INT},
})

