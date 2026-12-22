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

return shell

