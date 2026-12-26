--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the links case (see links.sh): the programs it attaches beside others at each tcx
-- hook, the others, and an XDP one.

local xdp    = require("bpf.xdp")
local tc     = require("bpf.tc")
local action = require("linux.xdp").action
local tcact  = require("linux.tc").action

local function ok(_)
	return tcact.OK
end

-- libbpf lists a section's programs together, so the XDP one comes between those of the two tcx hooks
tc.program(ok, {name = "gate", egress = true, default = tcact.OK})
xdp.program(function(_)
	return action.PASS
end, {name = "driver", default = action.PASS})
tc.program(ok, {name = "left", default = tcact.OK})
tc.program(ok, {name = "right", default = tcact.OK})

tc.program(ok, {name = "first", default = tcact.OK})
tc.program(ok, {name = "out", egress = true, default = tcact.OK})
tc.program(ok, {name = "second", default = tcact.OK})
return tc.program(ok, {name = "third", default = tcact.OK})

