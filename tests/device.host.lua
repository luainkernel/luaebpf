--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Links a second device to a pinned link's program, or detaches the link, for the device case (see device.sh).

local loader = require("luaebpf.loader")

local calls = {}

function calls.link(pin, device, path)
	local info = assert(loader.linkinfo(pin))
	assert(loader.link(info.program, info.type, device, path))
end

function calls.detach(pin)
	assert(loader.detach(pin))
end

calls[arg[1]](table.unpack(arg, 2))

