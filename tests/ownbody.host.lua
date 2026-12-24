--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Fails a check in a function this body calls, for the check case (see check.sh).

local check = require("luaebpf.check")

local function refuse()
	check(false, "%d is refused", 1)
end

-- the line check.sh reads
refuse()

