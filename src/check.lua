--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The check a refusal that names its caller's line is written with.
-- @module luaebpf.check

local CALLER <const> = 2 -- the function that calls check, as error and debug.getinfo count from it

-- a file's body names its own line and not its loader's, and a coroutine's first function has no caller
local function within(frame, file)
	return frame ~= nil and frame.source == file and frame.what ~= "main"
end

---
-- Raises the message where the condition does not hold, at the line that called into the file that
-- checks, whatever functions of that file are in between, or, where the file's own body makes that call,
-- at the line of the body. A call is a statement: `return check(...)` leaves no frame that says which
-- file checks.
-- @function luaebpf.check
-- @param cond the condition, which holds unless it is `false` or `nil`
-- @tparam string message a format of `string.format`
-- @param ... its arguments, evaluated whether or not the condition holds
-- @raise `<file>:<line>: <message>`, or `<message>` where a C function, as `pcall`, called into the file
local function check(cond, message, ...)
	if cond then
		return
	end
	local level = CALLER
	local file = debug.getinfo(level, "S").source
	while within(debug.getinfo(level, "S"), file) do
		level = level + 1
	end
	error(message:format(...), level)
end

return check

