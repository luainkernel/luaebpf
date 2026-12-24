--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the vlan case's twin (see vlan.sh).

local tc      = require("bpf.tc")
local lunatik = require("lunatik")
local reader  = require("tests_luaebpf.vlanreader")
local action  = require("linux.tc").action

return tc.program(reader(lunatik.runtime("tests_luaebpf/vlantwin")), {name = "vlantwin", default = action.SHOT})

