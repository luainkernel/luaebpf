--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the percpu case (see percpu.sh).

local map    = require("bpf.map")
local xdp    = require("bpf.xdp")
local action = require("linux.xdp").action

local KEY <const> = 7

local hashed  = map.percpu_hash("hashed", {key = "I4", value = "I8", entries = 4})
local indexed = map.percpu_array("indexed", {key = "I4", value = "I8", entries = 8})

-- one add to the key of each map, the hash's key inserted by the first run on a CPU
return xdp.program(function(_)
	hashed[KEY] = (hashed[KEY] or 0) + 1
	indexed[KEY] = (indexed[KEY] or 0) + 1
	return action.PASS
end, {name = "counter", default = action.PASS})

