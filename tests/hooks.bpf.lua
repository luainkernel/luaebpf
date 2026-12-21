--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the command and the relink cases (see command.sh and relink.sh): a program at each
-- hook a device has.

local xdp    = require("bpf.xdp")
local tc     = require("bpf.tc")
local action = require("linux.xdp").action
local tcact  = require("linux.tc").action

xdp.program(function(_)
	return action.PASS
end, {name = "driver", default = action.PASS})

tc.program(function(_)
	return tcact.OK
end, {name = "ingress", default = tcact.OK})

return tc.program(function(_)
	return tcact.OK
end, {name = "egress", egress = true, default = tcact.OK})

