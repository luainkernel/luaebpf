--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Kernel script of the vlan case (see vlan.sh).

local tc     = require("tc")
local reader = require("tests_luaebpf.vlanreader")
local action = require("linux.tc").action

local twin = {} -- in the runtime's place: it keeps what the interpreted function hands it

function twin:run(id)
	self.id = id
end

local interpret = reader(twin)

local function callback(ctx)
	interpret(ctx:skb())
	return ctx:argument():getint64(0) == twin.id and action.OK or action.SHOT
end

tc.attach(callback)

