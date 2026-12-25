--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Joins the value of a register no path set with another path's, for the types case (see types.sh).

require("luaebpf.standalone") -- ahead of the modules that require lunatik.class and lunatik.config

local abstract = require("luaebpf.emit.abstract")
local key      = require("luaebpf.emit.key")

local frame = {}
function frame.reach() end

-- a table a compiled function builds, as NEWTABLE leaves it in its register
local function built()
	local state = {}
	key.NEWTABLE(frame, 1, {a = 0}, state)
	return state[0]
end

local function joins(value, what)
	assert(value:join(abstract.unset) == value, what .. " is not kept by a join with an unset register")
	assert(abstract.unset:join(value) == value, "an unset register does not join as " .. what)
end

assert(abstract.unset:typename() == "undefined value", "an unset register is not an undefined value")
assert(abstract.unset:handler("CALL") == nil, "an unset register has a handler")
joins(abstract.value{t = abstract.INT, k = 7, name = "port"}, "a named constant")
joins(built(), "a table built as a map key")

