--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The commands the compiler and its command run through the host's shell.
-- @module luaebpf.shell

local shell = {}

---
-- Quotes a word, so the shell hands it to the command as it is.
-- @function luaebpf.shell.quote
-- @tparam string word
-- @treturn string
function shell.quote(word)
	return "'" .. word:gsub("'", "'\\''") .. "'"
end

---
-- Runs a command line and reads what it prints, on stderr too.
-- @function luaebpf.shell.read
-- @tparam string command
-- @treturn string|nil what it printed, without its last newline, or nil where it failed
-- @treturn string what it printed, where it failed
function shell.read(command)
	local pipe = io.popen(command .. " 2>&1", "r")
	local output = pipe:read("a"):gsub("\n$", "")
	if not pipe:close() then
		return nil, output
	end
	return output
end

return shell

