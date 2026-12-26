--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Sends luaebpf run the signal $LUAEBPF_SIGNAL names between the pin of its maps and its attach, in the
-- command that runs this file first through LUA_INIT, for the command case (see command.sh).

local pins = require("luaebpf.pins")

local pin = pins.pin

function pins.pin(...)
	assert(pin(...))
	io.popen("kill -s $LUAEBPF_SIGNAL $PPID"):close() -- os.execute would ignore SIGINT while it waits
	return true
end

