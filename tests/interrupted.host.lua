--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Sends luaebpf run the signal $LUAEBPF_SIGNAL names between its load and its attach, in the command
-- that runs this file first through LUA_INIT, for the command case (see command.sh).

local loader = require("luaebpf.loader")

local open = loader.open

local interrupted = {}
interrupted.__index = interrupted

function interrupted:load(root)
	assert(self.program:load(root))
	io.popen("kill -s $LUAEBPF_SIGNAL $PPID"):close() -- os.execute would ignore SIGINT while it waits
	return true
end

function loader.open(object)
	return setmetatable({program = assert(open(object))}, interrupted)
end

