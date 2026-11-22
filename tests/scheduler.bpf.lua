--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the scheduler case (see scheduler.sh).

local scx = require("bpf.scx")
local map = require("bpf.map")

local counts = map.array("counts", {key = "I4", value = "I4", entries = 1})

return scx.scheduler{
	name = "scheduler",
	init = function()
		local count, sum = counts[0], 0
		if count then
			for i = 1, 100 // count do
				sum = sum + i
			end
		end
		return sum
	end,
}

