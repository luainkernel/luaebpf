--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Checks what holds, and what fails in a coroutine of this file alone, for the check case (see check.sh).

local check = require("luaebpf.check")

local function refuse()
	check(false, "%d is refused", 1)
end

check(true, "%d", "no number") -- formatted, this message raises an error of its own
local ok, message = coroutine.resume(coroutine.create(refuse))
assert(not ok and message == "1 is refused", "a coroutine of this file alone raises " .. tostring(message))

