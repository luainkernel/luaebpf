--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Stands in for an installed Lunatik: the compiler reads what it needs of Lunatik from the copies
-- `make` leaves in `standalone/`, installed beside this module. Requiring it adds
-- them to `package.path`, after an installed Lunatik's, so `lunatik.class` and `lunatik.config`
-- are found on a host with no Lunatik.
-- @module luaebpf.standalone

local shell = require("crater.shell")

local COPIES <const> = select(2, ...):match("^(.*/)") .. "standalone/"

package.path = package.path .. ";" .. COPIES .. "?.lua"

local standalone = {}

---
-- The shell command that runs `lunatic`: the copy, built from the `lua/` the bytecode tables are
-- printed from, or, where `make install` put none, the one on the `PATH`.
-- @field luaebpf.standalone.lunatic
standalone.lunatic = "PATH=" .. shell.quote(COPIES) .. ":\"$PATH\"; lunatic"

---
-- Where `package.searchpath` finds the copies of the kernel scripts.
-- @field luaebpf.standalone.scripts
standalone.scripts = COPIES .. "scripts/?.lua"

return standalone

