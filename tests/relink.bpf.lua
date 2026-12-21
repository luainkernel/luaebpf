--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the relink case (see relink.sh) that a run attaches first: a map, and no place to
-- stop at, so the object declares no map of the counts.

local map    = require("bpf.map")
local xdp    = require("bpf.xdp")
local action = require("linux.xdp").action

local _ = map.array("kept", {key = "I4", value = "I8", entries = 4})

return xdp.program(function(_)
	return action.PASS
end, {name = "side", default = action.PASS})

